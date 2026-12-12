# Family classifier round 2, 2026-12-12

Plan fixed before the run (ml/family_round2.py docstring). Same split as round 1. Candidates compared on validation macro F1; only the chosen one is scored on test.

| Candidate | Validation macro F1 | Notes |
|---|---|---|
| tfidf_lr | 0.6519 | weight decay 1e-05, 6470 features, 61.2 s |
| cnn | 0.6927 | best epoch 19, 533.8 s |
| bilstm_pool | 0.6495 | best epoch 20, 1408.2 s |

Chosen: cnn. Test accuracy 0.6732, macro F1 0.6850 (round 1 LSTM: 0.4592, 0.4536).

| Family | Test F1 |
|---|---|
| Adware | 0.7925 |
| Backdoor | 0.6944 |
| Downloader | 0.7692 |
| Dropper | 0.6621 |
| Spyware | 0.6265 |
| Trojan | 0.5627 |
| Virus | 0.8114 |
| Worms | 0.5612 |
