const fs = require("node:fs");

async function main() {
  const source = fs.readFileSync("tests/fixtures/greeting.js", "utf8");
  // Only load the fixture's literal export. Candidate code outside this grammar is never executed.
  const literalExport = /^\s*export\s+const\s+greeting\s*=\s*(['"])[^"'\\\r\n]*\1\s*;?\s*$/u;
  if (!literalExport.test(source)) {
    console.error("Expected a JavaScript greeting exported as a string literal.");
    process.exitCode = 2;
    return;
  }

  const uri = "data:text/javascript;base64," + Buffer.from(source).toString("base64");
  const { greeting } = await import(uri);
  const passed = greeting === "Welcome!";
  console.log(JSON.stringify({ cases: { greeting: { status: passed ? "passed" : "failed", value: greeting } } }));
  process.exitCode = passed ? 0 : 1;
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 2;
});
