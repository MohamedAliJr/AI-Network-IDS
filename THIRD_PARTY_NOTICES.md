# Third-party software

## Monitor dependencies

The monitor requires a separately installed Java CICFlowMeter build and
tcpdump. They are not distributed in this repository.

- Java CICFlowMeter: https://github.com/ahlashkari/CICFlowMeter
- tcpdump: https://www.tcpdump.org/

## Training datasets

The current model pair uses CIC-IDS2017, CSE-CIC-IDS2018, and CICDDoS2019.
Dataset descriptions are available from the Canadian Institute for Cybersecurity.

- CSE-CIC-IDS2018: https://www.unb.ca/cic/datasets/ids-2018.html
- CICDDoS2019: https://www.unb.ca/cic/datasets/ddos-2019.html

Dataset:
https://www.unb.ca/cic/datasets/ids-2017.html

Dataset usage and redistribution policy:
https://www.unb.ca/cic/datasets/

Reference:

Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani.
"Toward Generating a New Intrusion Detection Dataset and
Intrusion Traffic Characterization."
Proceedings of the 4th International Conference on
Information Systems Security and Privacy (ICISSP), 2018,
pp. 108-116.

DOI: https://doi.org/10.5220/0006639801080116

The raw training dataset is not distributed in this
repository.

## Machine learning dependencies

Scikit-learn:
- License: BSD 3-Clause
- https://github.com/scikit-learn/scikit-learn

Joblib:
- License: BSD 3-Clause
- https://github.com/joblib/joblib

These dependencies are installed separately through
the Python requirements files.
