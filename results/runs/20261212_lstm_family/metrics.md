# LSTM family classifier, 2026-12-12

Dataset: Mal-API-2019 (ocatak/malware_api_class @ 446f0c7), 7107 sequences, 8 families. Split 4976/1066/1065 (seed 100).
Model: embedding 64, LSTM 128, max length 400 after collapsing repeats, best epoch 12 of 15 by validation macro F1. CPU, torch 2.15.0+cpu. Training time 322.8 s. One run, one seed.

| Model (test set) | Accuracy | Macro F1 |
|---|---|---|
| LSTM | 0.4592 | 0.4536 |
| Nearest centroid on API counts (baseline) | 0.4000 | 0.3960 |

| Family | LSTM F1 | Baseline F1 |
|---|---|---|
| Adware | 0.6374 | 0.3596 |
| Backdoor | 0.5254 | 0.4426 |
| Downloader | 0.6242 | 0.5497 |
| Dropper | 0.3810 | 0.3750 |
| Spyware | 0.1798 | 0.2657 |
| Trojan | 0.3111 | 0.3333 |
| Virus | 0.5538 | 0.5795 |
| Worms | 0.4161 | 0.2625 |

LSTM confusion matrix (rows = true, columns = predicted):

| | Adware | Backdoor | Downloader | Dropper | Spyware | Trojan | Virus | Worms |
|---|---|---|---|---|---|---|---|---|
| Adware | 29 | 1 | 7 | 6 | 1 | 2 | 11 | 0 |
| Backdoor | 0 | 88 | 9 | 11 | 11 | 10 | 13 | 8 |
| Downloader | 2 | 7 | 93 | 8 | 2 | 8 | 14 | 16 |
| Dropper | 1 | 15 | 6 | 56 | 6 | 16 | 28 | 5 |
| Spyware | 1 | 26 | 5 | 33 | 16 | 18 | 15 | 11 |
| Trojan | 1 | 20 | 18 | 23 | 7 | 42 | 26 | 13 |
| Virus | 0 | 6 | 1 | 7 | 5 | 9 | 108 | 14 |
| Worms | 0 | 22 | 9 | 17 | 5 | 15 | 25 | 57 |
