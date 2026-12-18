name: latency-brief
steps:
  - id: screen
    command: python3 inbox.py screen
  - id: review
    approval: "Include the structural-only measurements in the local digest? Notes stay out."
    stdin: $screen.json
  - id: brief
    command: python3 inbox.py digest
    stdin: $screen.json
    condition: $review.approved
