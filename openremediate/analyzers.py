from .mypy_rescan import MypyRescan
from .ruff import RuffRescan


class AnalyzerRecipes:
    """Resolve saved analyzer recipes against the CLI's built-in profiles."""

    profiles = {profile.name: profile for profile in (RuffRescan, MypyRescan)}

    @classmethod
    def profile(cls, name):
        if not isinstance(name, str) or name not in cls.profiles:
            raise ValueError("Unknown trusted analyzer profile.")
        return cls.profiles[name]

    @classmethod
    def resolve(cls, recipe, finding, path, env):
        if not isinstance(recipe, dict):
            raise ValueError("Expected a recorded analyzer recipe object.")
        profile = cls.profile(recipe.get("analyzer"))
        if recipe != profile.recipe(finding, path):
            raise ValueError(f"Recorded {profile.label} recipe does not match the trusted profile and proposal path.")
        return profile(env)
