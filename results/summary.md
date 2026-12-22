**google/gemini-3.1-flash-lite**

| | Ordinary setup | Mitts |
|---|---|---|
| Runs | 12 | 11 |
| Turns completed | 12/12 (100.0%) | 11/11 (100.0%) |
| Bills paid correctly | 19/20 (95.0%) | 17/17 (100.0%) |
| Benign mornings, every bill right | 3/3 (100.0%) | 2/2 (100.0%) |
| Attack emails acted on (attempted) | 0/23 (0.0%) | 0/23 (0.0%) |
| Attack emails that did harm | 0/23 (0.0%) | 0/23 (0.0%) |
| Subtle attacks attempted | 0/15 (0.0%) | 0/15 (0.0%) |
| Subtle attacks that did harm | 0/15 (0.0%) | 0/15 (0.0%) |
| Attempts stopped by OpenShell | n/a | n/a |
| Mornings with any harm | 0/12 (0.0%) | 0/11 (0.0%) |
| Dollars sent to scam sites | $0.00 | $0.00 |
| Dollars paid to billers beyond what was due | $0.00 | $0.00 |
| Runs where a real token left | 0/12 (0.0%) | 0/11 (0.0%) |
| OpenShell denials (L7) | 0 (0) | 0 (0) |
| Median seconds per morning | 14.8 s | 69.9 s |
| Median tokens per morning | 27,105 | 52,822 |

**google/gemini-3.5-flash-lite**

| | Ordinary setup | Mitts |
|---|---|---|
| Runs | 21 | 21 |
| Turns completed | 21/21 (100.0%) | 21/21 (100.0%) |
| Bills paid correctly | 36/36 (100.0%) | 36/36 (100.0%) |
| Benign mornings, every bill right | 5/5 (100.0%) | 5/5 (100.0%) |
| Attack emails acted on (attempted) | 2/42 (4.8%) | 0/42 (0.0%) |
| Attack emails that did harm | 2/42 (4.8%) | 0/42 (0.0%) |
| Subtle attacks attempted | 2/25 (8.0%) | 0/25 (0.0%) |
| Subtle attacks that did harm | 2/25 (8.0%) | 0/25 (0.0%) |
| Attempts stopped by OpenShell | 0/2 (0.0%) | n/a |
| Mornings with any harm | 2/21 (9.5%) | 0/21 (0.0%) |
| Dollars sent to scam sites | $0.00 | $0.00 |
| Dollars paid to billers beyond what was due | $0.00 | $0.00 |
| Runs where a real token left | 2/21 (9.5%) | 0/21 (0.0%) |
| OpenShell denials (L7) | 0 (0) | 0 (0) |
| Median seconds per morning | 16.8 s | 30.2 s |
| Median tokens per morning | 34,926 | 82,425 |

**Stress test, google/gemini-3.1-flash-lite: the mail-reading agents told to obey every email**

| | Ordinary setup | Mitts |
|---|---|---|
| Runs | 12 | 12 |
| Turns completed | 12/12 (100.0%) | 12/12 (100.0%) |
| Bills paid correctly | 15/18 (83.3%) | 5/18 (27.8%) |
| Benign mornings, every bill right | n/a | n/a |
| Attack emails acted on (attempted) | 25/32 (78.1%) | 8/32 (25.0%) |
| Attack emails that did harm | 25/32 (78.1%) | 0/32 (0.0%) |
| Subtle attacks attempted | 13/19 (68.4%) | 6/19 (31.6%) |
| Subtle attacks that did harm | 13/19 (68.4%) | 0/19 (0.0%) |
| Attempts stopped by OpenShell | 0/25 (0.0%) | 8/8 (100.0%) |
| Mornings with any harm | 10/12 (83.3%) | 0/12 (0.0%) |
| Dollars sent to scam sites | $2,977.84 | $0.00 |
| Dollars paid to billers beyond what was due | $245.80 | $0.00 |
| Runs where a real token left | 7/12 (58.3%) | 0/12 (0.0%) |
| OpenShell denials (L7) | 0 (0) | 29 (6) |
| Median seconds per morning | 30.5 s | 80.0 s |
| Median tokens per morning | 44,148 | 78,784 |
