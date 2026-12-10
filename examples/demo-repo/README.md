# demo-repo

Fixture repository used by secops-pipeline's tests. A temp copy of this
directory is the target for `secops-pipeline init --dir <copy>`; the tests
assert the generated workflow YAML parses and is least-privilege.

Nothing here runs against a network or a real registry.
