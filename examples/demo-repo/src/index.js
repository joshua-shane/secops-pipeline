"use strict";
// Demo-repo entry point. Pure fixture: no network, no secrets, no logic worth
// scanning — it exists so `secops-pipeline init` has a repository to write into.
function greet(name) {
  return `hello ${String(name)}`;
}

module.exports = { greet };

if (require.main === module) {
  console.log(greet(process.argv[2] ?? "world"));
}
