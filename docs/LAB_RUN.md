# Lab PC run: prompt v4 and Set 4

Built on the laptop on 2026-12-12 without any model. Everything below has been tested with a
fake model (tests/test_set4_kit.py); no real model has run on v4 or Set 4 yet.

## What is in the kit
- `llm/prompts/v4.py`: prompt v4. Based on v3b. Asks for Image|endswith OR OriginalFileName
  (renamed programs) and one word or flag per value (extra spaces). Written before Set 4.
- `generator/techniques_set4.py`: Set 4, 20 new techniques. Each has a shown line, a hidden
  variant, a harmless line and 2 extra harmless lines. Reference rules from SigmaHQ commit
  97a340da (`data/sigmahq_rules_set4/`, `results/techniques_set4.csv`).
- `SET4_LOCK.md`: hashes of Set 4, its rules, prompt v4 and the gate v2 code.
- `llm/run_v4.py`: runs everything and scores it with the FYP-I strict gate and gate v2.

Checked on the laptop: all 20 SigmaHQ rules PASS both gates on Set 4 and stay quiet on all 40
extra harmless lines; a copy of the shown line is TOO_NARROW for all 20 techniques.

## Steps on the lab PC
Run each line on its own in PowerShell, from the repo folder.

1. Get the fyp2-modules branch onto the lab PC, then check the Python packages:
   ```powershell
   python -m pip show pysigma pysigma-backend-sqlite pyyaml
   ```
   pySigma must be 1.5.1. If it is 2.x, run `python -m pip install "pysigma==1.5.1"`.
2. Check the code and the locks:
   ```powershell
   python -m pytest tests -q
   ```
   ```powershell
   python tools/check_frozen.py
   ```
   ```powershell
   python tools/lock_set4.py --verify
   ```
3. Check the models: `ollama list` must show qwen2.5-coder:14b and qwen2.5-coder:7b, and
   `ollama ps` should show nothing else running.
4. Development run on Set 1 (144 rules):
   ```powershell
   python llm/run_v4.py dev
   ```
5. Final run on Set 4 (240 rules). Once only:
   ```powershell
   python llm/run_v4.py final --reason "FYP-II final test of prompt v4 against the frozen prompts"
   ```

Time: FYP-I measured about 6 seconds per rule for both qwen models, so a rough guess is
15 to 30 minutes for step 4 and 25 to 45 minutes for step 5. Not measured for v4.

## Rules the script enforces
- It stops before starting if Ollama is down, a model is missing, or another run is going
  (`results/RUN_IN_PROGRESS.txt`).
- The final stage stops if `--reason` is missing, `SET4_LOCK.md` or `FROZEN.md` does not verify,
  or `results/set4_use_log.csv` already has a run.
- If a run crashes, its folder gets `INVALID_PARTIAL.txt` and `RUN_IN_PROGRESS.txt` stays.
  Do not delete it and run again without deciding why the run stopped.
- Both stages run all 4 configurations (14b v3b, 14b v4, 7b v3a, 7b v4). Nothing is chosen
  from the Set 1 results, so Set 1 cannot steer the Set 4 numbers.

## What to report
From each run folder's `summary.md`: FYP-I strict PASS, gate v2 PASS, NOISY_EXTRA, robust
count and the three evasion columns, per model and prompt. Also report model, quantisation
(settings.json, model_info), prompt version, set, gate, temperature 0.2, 3 repeats and the date.
Set 4 was designed by the same person who wrote prompt v4 (on the laptop, with Claude); write
that down as a limitation.
