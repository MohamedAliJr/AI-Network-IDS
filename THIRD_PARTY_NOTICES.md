# Third-party software

## Python CICFlowMeter

- Upstream developer: Hieu Le
- Reference package version: 0.5.0
- License: MIT
- Source: https://github.com/hieulw/cicflowmeter
- Package: https://pypi.org/project/cicflowmeter/0.5.0/

This project includes a customized Python CICFlowMeter
implementation in vendor/cicflowmeter/.

The original package license is preserved in
vendor/cicflowmeter/LICENSE.

Local modifications support the project's flow export
and model feature compatibility requirements.

Other Python dependencies retain their respective licenses.
The upstream MIT license does not automatically apply
to the entire AI Network IDS project or its trained model.

## Training dataset: CIC-IDS2017

The deployed Random Forest Test16 model was trained using
the CIC-IDS2017 dataset provided by the Canadian Institute
for Cybersecurity, University of New Brunswick.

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
