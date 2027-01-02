# For the test scripts with the recorder of bond-hold-rx.py: `record(node, since)`.
{ pkgs }:
''
  def record(node, since=0.0):
      """What the recorder of `node` has seen since `since`; an error if the record is not complete."""
      output = node.succeed("${pkgs.python3}/bin/python3 ${./bond-hold-rows.py} /run/hold-rx.jsonl " + repr(since))
      checksum, _, result = output.strip().partition(" ")
      assert hashlib.sha256(result.encode()).hexdigest() == checksum, "the console has lost a part of the result: " + output[:300]
      return json.loads(result)
''
