# Running the Task
1. Run `python3 -u tasks/chain-detector/orchestrator.py --max-rounds <max iterations> --max-candidates <max candidates>`. This collects property reads, then makes HTML anchor elements with the discovered candidates as id/name fields. Hulk is rerurn with these injected elements, and this continues until max iterations or max candidates is hit, or nothing new is found.
2. Run `python3 tasks/chain-detector/compare_traces.py "<path to session>"` to find new properties reachable after each iteration.

The URL to be visited can be specified in `config.scheduler.yml`.