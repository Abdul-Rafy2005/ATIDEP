# Family classifier on real CAPE reports (Avast-CTU), 2026-12-12

Time split as in the dataset paper: before 2019-08-01 = train (37512), later = test (11464). Choice made on validation = train samples from 2019-06-01 (3575), fitted on the older 33937. Test scored once.

| Features | Weight decay | Features kept | Val accuracy | Val macro F1 |
|---|---|---|---|---|
| behaviour | 1e-06 | 70984 | 0.9838 | 0.9357 |
| behaviour | 1e-05 | 70984 | 0.9776 | 0.9349 |
| behaviour | 0.0001 | 70984 | 0.9706 | 0.9167 |
| all | 1e-06 | 77362 | 0.9815 | 0.9622 |
| all | 1e-05 | 77362 | 0.9801 | 0.9513 |
| all | 0.0001 | 77362 | 0.9667 | 0.9075 |

Chosen: all, weight decay 1e-06. Train accuracy 0.9974. **Test accuracy 0.9491, macro F1 0.9243.** Paper's HMIL model on the same split: test accuracy 0.945.

| Family | Test support | Recall | Precision | F1 |
|---|---|---|---|---|
| Adload | 5 | 1.0000 | 1.0000 | 1.0000 |
| Emotet | 3529 | 0.8646 | 0.9964 | 0.9258 |
| HarHar | 69 | 0.9855 | 1.0000 | 0.9927 |
| Lokibot | 685 | 0.9752 | 0.8156 | 0.8883 |
| Qakbot | 393 | 0.9924 | 0.9898 | 0.9911 |
| Swisyn | 4258 | 0.9984 | 0.9998 | 0.9991 |
| Trickbot | 1336 | 0.9626 | 0.9802 | 0.9713 |
| Ursnif | 502 | 0.9641 | 0.8403 | 0.8980 |
| Zeus | 144 | 0.9722 | 0.5983 | 0.7407 |
| njRAT | 543 | 0.9890 | 0.7237 | 0.8358 |

Confusion (rows true, columns predicted, order as above):

```
     5      0      0      0      0      0      0      0      0      0
     0   3051      0    139      4      0     23     88     52    172
     0      0     68      0      0      0      0      0      0      1
     0      0      0    668      0      0      0      1      2     14
     0      0      0      0    390      0      0      1      2      0
     0      1      0      2      0   4251      0      1      1      2
     0      4      0      6      0      0   1286      0     34      6
     0      4      0      2      0      0      2    484      1      9
     0      2      0      0      0      1      0      0    140      1
     0      0      0      2      0      0      1      1      2    537
```
