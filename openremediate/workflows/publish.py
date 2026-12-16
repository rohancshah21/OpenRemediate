import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from urllib.parse import quote, urlsplit

from openremediate.repair.bundle import ValidationBundle
from openremediate.repair.proposal import proposal_path
from openremediate.repository import GitRepository


REPO_NAME = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
GITHUB_URL = "https://github.com"


def repository_name(value):
    if not isinstance(value, str) or not REPO_NAME.fullmatch(value):
        raise ValueError("Expected a GitHub repository in OWNER/REPO format.")
    if any(part in {".", ".."} for part in value.split("/")):
        raise ValueError("Expected a GitHub repository in OWNER/REPO format.")
    return value


def upstream_name(proposal, explicit):
    source = proposal.record.get("source")
    if source is None:
        if explicit is None:
            raise ValueError("The bundle has no repository URL. Specify --repo OWNER/REPO.")
        return repository_name(explicit)

    url = urlsplit(source["url"])
    if (url.scheme, url.netloc) != ("https", "github.com") or url.query or url.fragment:
        raise ValueError("Publishing requires a GitHub.com HTTPS source URL.")
    recorded = repository_name(url.path.strip("/").removesuffix(".git"))
    if explicit is not None and repository_name(explicit).lower() != recorded.lower():
        raise ValueError("--repo must match the repository recorded in the bundle.")
    return recorded


class GitHubError(ValueError):
    def __init__(self, message):
        super().__init__(message)
        match = re.search(r"\(HTTP (\d{3})\)", message)
        self.status = int(match.group(1)) if match else None


class GitHub:
    """Use the active GitHub CLI credential without exporting its token."""

    def api(self, endpoint, *, fields=None, payload=None):
        command = ["gh", "api", "--hostname", "github.com", endpoint]
        if fields:
            command.extend(("--method", "GET"))
            for name, value in fields.items():
                command.extend(("--raw-field", f"{name}={value}"))
        if payload is not None:
            command.extend(("--method", "POST", "--input", "-"))
        try:
            result = subprocess.run(
                command, input=json.dumps(payload) if payload is not None else None,
                capture_output=True, text=True, timeout=60,
            )
        except FileNotFoundError as error:
            raise ValueError("Publishing requires GitHub CLI on PATH. Install gh and run gh auth login.") from error
        if result.returncode:
            raise GitHubError(result.stderr.strip() or "GitHub CLI request failed.")
        return json.loads(result.stdout)

    def repository(self, name, *, missing_ok=False):
        try:
            return self.api(f"repos/{name}")
        except GitHubError as error:
            if missing_ok and error.status == 404:
                return None
            raise

    def open_pr(self, upstream, base, head, marker):
        pulls = self.api(f"repos/{upstream}/pulls", fields={"state": "open", "base": base, "head": head})
        if not pulls:
            return None
        for pull in pulls:
            if marker in (pull["body"] or ""):
                return pull
        raise ValueError(f"An open pull request already uses {head}, but it does not match this bundle.")

    def ensure_fork(self, upstream, fork_name):
        fork = self.repository(fork_name, missing_ok=True)
        if fork is None:
            try:
                self.api(f"repos/{upstream['full_name']}/forks", payload={})
            except GitHubError as error:
                if error.status != 422 or self.repository(fork_name, missing_ok=True) is None:
                    raise
            for attempt in range(8):
                fork = self.repository(fork_name, missing_ok=True)
                if fork is not None:
                    break
                if attempt < 7:
                    sleep(2)
        if fork is None:
            raise ValueError(f"GitHub is still preparing {fork_name}. Rerun publish when the fork is ready.")
        upstream_root = (upstream.get("source") or upstream)["id"]
        fork_root = (fork.get("source") or {}).get("id")
        approved_name = repository_name(fork["full_name"]).lower() == fork_name.lower()
        if not approved_name or not fork["fork"] or fork_root != upstream_root:
            raise ValueError(f"{fork_name} is not a fork of the upstream repository.")
        return fork


class PublishBranch:
    """Prepare and push one verified tree without modifying the contributor's checkout."""

    def __init__(self, path, login, actor_id):
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        env.update(
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
            GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https", GIT_NO_REPLACE_OBJECTS="1",
            GIT_AUTHOR_NAME=login, GIT_COMMITTER_NAME=login, LC_ALL="C",
            GIT_AUTHOR_EMAIL=f"{actor_id}+{login}@users.noreply.github.com",
            GIT_COMMITTER_EMAIL=f"{actor_id}+{login}@users.noreply.github.com",
        )
        self.repository = GitRepository(path, env=env, timeout=120)

    def remote(self, *args):
        return self.repository.run(
            "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
            "-c", "http.followRedirects=false", *args,
        )

    def prepare(self, upstream, proposal):
        repo = self.repository
        repo.output("init", "--quiet", "--template=")
        fetched = self.remote(
            "fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules",
            "--", f"{GITHUB_URL}/{upstream}.git", proposal.base_commit,
        )
        if fetched.returncode:
            raise ValueError(f"Could not fetch the recorded base commit: {repo.error(fetched)}")
        repo.output("checkout", "--quiet", "--detach", proposal.base_commit)
        patch = proposal.diff
        patch.apply(repo)
        if set(filter(None, repo.output("diff", "--cached", "--name-only", "-z").split("\0"))) != set(patch.paths):
            raise ValueError("The staged patch must change exactly the files recorded in the proposal.")
        diff = repo.output("diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames")
        if not diff:
            raise ValueError("The saved proposal does not change the upstream checkout.")
        return diff + "\n"

    def branch_exists(self, url, ref, base):
        repo = self.repository
        fetched = self.remote("ls-remote", "--exit-code", "--refs", "--", url, ref)
        if fetched.returncode == 2:
            return False
        if fetched.returncode:
            raise repo.error(fetched)
        fetched = self.remote("fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", url, ref)
        if fetched.returncode:
            raise repo.error(fetched)
        parent = repo.output("show", "-s", "--format=%P", "FETCH_HEAD")
        remote_tree = repo.output("rev-parse", "FETCH_HEAD^{tree}")
        if parent != base or remote_tree != repo.output("write-tree"):
            raise ValueError(f"The fork branch {ref} exists with different contents.")
        return True

    def push(self, upstream, fork_name, branch, base, title):
        repo = self.repository
        url, ref = f"{GITHUB_URL}/{fork_name}.git", f"refs/heads/{branch}"
        if self.branch_exists(url, ref, base):
            return
        repo.output("commit", "--quiet", "--no-gpg-sign", "-m", title)
        args = ("push", "--quiet", f"--force-with-lease={ref}:", "--", url, f"HEAD:{ref}")
        pushed = self.remote(*args)
        if pushed.returncode and "shallow update not allowed" in pushed.stderr:
            fetched = self.remote(
                "fetch", "--quiet", "--unshallow", "--no-tags", "--no-recurse-submodules",
                "--", f"{GITHUB_URL}/{upstream}.git", base,
            )
            if fetched.returncode:
                raise repo.error(fetched)
            pushed = self.remote(*args)
        if pushed.returncode and not self.branch_exists(url, ref, base):
            raise repo.error(pushed)


class BundlePublisher:
    def __init__(self, github=None):
        self.github = github or GitHub()

    @staticmethod
    def add_arguments(parser):
        parser.add_argument("bundle", type=Path, help="Saved validation bundle")
        parser.add_argument("--repo", help="GitHub OWNER/REPO for a bundle without a source URL")
        parser.add_argument("--base", help="Upstream target branch (default: repository default branch)")
        parser.add_argument("--same-repo", action="store_true", help="Push a review branch to a repository you can write to")

    @staticmethod
    def body(bundle, marker):
        validation = bundle.record["validation"]

        def status(record):
            value = record["status"]
            if not isinstance(value, str) or re.fullmatch(r"[a-z_]{1,40}", value) is None:
                raise ValueError("Invalid status in saved validation report.")
            return value

        scanner = validation["scanner"]
        lines = [
            "Proposed by OpenRemediate.", "", "### Recorded validation evidence", "",
            f"- Base commit `{bundle.record['base_commit']}`",
            f"- Saved diff SHA-256 `{bundle.record['diff_sha256']}`",
            f"- Patch application `{status(validation['patch_application'])}`",
            f"- Scanner `{status(scanner)}`",
        ]
        for position in ("base", "patched"):
            lines.append(f"- Behavior check ({position}) `{status(validation['checks'][position])}`")
            if position in scanner:
                lines.append(f"- Scanner finding ({position}) `{status(scanner[position])}`")
        profile = scanner.get("source_profile")
        if profile:
            def literal(value):
                return json.dumps(value).replace("`", "\\u0060")
            lines.extend([
                f"- Source scanner version `{literal(profile['scanner_version'])}`",
                f"- Upstream ruleset `{literal(profile['name'])}`",
                f"- Ruleset SHA-256 `{literal(profile['ruleset_sha256'])}`",
            ])
            if scanner["new_findings"] is not None:
                lines.append(f"- New findings in the checked scope: {len(scanner['new_findings'])}")
        if validation.get("check_command"):
            command = json.dumps(validation["check_command"]).replace("`", "\\u0060")
            lines.extend(["", "Recorded replay command arguments", "", "```json", command, "```", ""])
        verification = bundle.recorded_verification
        label = "Analyzer" if "imported_analyzer" in scanner else "Semgrep"
        if validation.get("verification_basis") == "behavior":
            label = "Behavior"
        for path in validation.get("files_changed", []):
            lines.append(f"- Patched file `{proposal_path(path)}`")
        lines.append(f"- {label} verification `{status(verification)}`")
        if verification["reasons"]:
            lines.extend(("", "```text"))
            lines.extend(
                json.dumps(reason, ensure_ascii=False).replace("`", "\\u0060")
                for reason in verification["reasons"]
            )
            lines.append("```")
        return "\n".join([*lines, "", marker])

    @staticmethod
    def approve(upstream, base, destination, branch, title, body, validation, diff):
        print(f"Target: {upstream}:{base}\nPush branch: {destination}:{branch}\nTitle: {title}\n", file=sys.stderr)
        print(body, file=sys.stderr)
        print("\nSaved validation report:\n" + json.dumps(validation, indent=2), file=sys.stderr)
        visible = re.sub(
            r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]",
            lambda match: ascii(match[0])[1:-1], diff,
        )
        print("\nDiff to publish:\n" + visible, file=sys.stderr, end="")
        print("\nType publish to push the branch and open a draft pull request: ", file=sys.stderr, end="", flush=True)
        try:
            return input().strip() == "publish"
        except EOFError:
            return False

    def run(self, args):
        bundle = ValidationBundle.read(args.bundle)
        proposal, _ = bundle.verify()
        upstream = self.github.repository(upstream_name(proposal, args.repo))
        target = repository_name(upstream["full_name"])
        actor = self.github.api("user")
        login = actor["login"]
        fork_name = repository_name(f"{login}/{upstream['name']}")
        if args.same_repo:
            if not upstream.get("permissions", {}).get("push"):
                raise ValueError("--same-repo requires write access to the target repository.")
        elif fork_name.lower() == target.lower():
            raise ValueError("Publishing requires an upstream repository you can fork into your GitHub account.")
        base = args.base if args.base is not None else upstream["default_branch"]
        if not base:
            raise ValueError("Specify a nonempty upstream branch with --base.")
        identity = hashlib.sha256(json.dumps(
            [target.lower(), base, proposal.base_commit, proposal.diff.digest()],
        ).encode()).hexdigest()
        branch = f"openremediate/{identity[:24]}"
        destination = target if args.same_repo else fork_name
        head = f"{destination.split('/')[0]}:{branch}"
        marker = f"<!-- openremediate:{identity} -->"
        existing = self.github.open_pr(target, base, head, marker)
        if existing:
            return self.result(existing, "existing"), 0

        title = f"OpenRemediate: update {proposal.diff.path}"[:120]
        body = self.body(bundle, marker)
        with TemporaryDirectory(prefix="openremediate-publish-") as directory:
            checkout = PublishBranch(Path(directory).resolve(), login, actor["id"])
            diff = checkout.prepare(target, proposal)
            if not self.approve(
                target, base, destination, branch, title, body, bundle.record["validation"], diff,
            ):
                return {"status": "cancelled"}, 1

            tip = self.github.api(f"repos/{target}/branches/{quote(base, safe='')}")["commit"]["sha"]
            if tip != proposal.base_commit:
                comparison = self.github.api(f"repos/{target}/compare/{proposal.base_commit}...{tip}")
                if comparison["merge_base_commit"]["sha"] != proposal.base_commit:
                    raise ValueError("The recorded base commit is not an ancestor of the upstream target branch.")
            if not args.same_repo:
                destination = repository_name(self.github.ensure_fork(upstream, fork_name)["full_name"])
            checkout.push(target, destination, branch, proposal.base_commit, title)
            try:
                pull = self.github.api(f"repos/{target}/pulls", payload={
                    "title": title, "body": body, "head": head, "base": base, "draft": True,
                })
            except GitHubError as error:
                existing = self.github.open_pr(target, base, head, marker) if error.status == 422 else None
                if existing is None:
                    raise
                return self.result(existing, "existing"), 0
        return self.result(pull, "published"), 0

    @staticmethod
    def result(pull, status):
        return {"status": status, "url": pull["html_url"], "draft": pull["draft"]}
