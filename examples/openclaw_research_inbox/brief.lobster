name: latency-brief
steps:
  - id: screen
    command: ./.venv/bin/python3 inbox.py screen
    approval: "Include the structural-only measurements in the local digest? Notes stay out."
  - id: brief
    command: ./.venv/bin/python3 inbox.py digest
    stdin: $screen.json
    condition: $screen.approved
