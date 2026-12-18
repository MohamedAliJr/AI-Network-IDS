# Architecture

The monitor exports flow CSVs. The Windows receiver imports production capture
files over authenticated SFTP and tracks each file's read offset in SQLite.
The inference worker loads the autoencoder and Random Forest from the model
directories configured in settings.yaml. Model metadata defines feature order,
file checksums and the thresholds used for verdicts.

The autoencoder classifies compatible Java CICFlowMeter flows. The Random
Forest names flagged attacks and returns UNKNOWN_ATTACK when the winning vote
or margin is too low. The Java exporter supplies the feature schema for both
models.

The Streamlit dashboard reads the database. Its traffic scope applies to the
overview, charts, explorer and detection tab. Receiver and monitor health show
the state of those services independently of the selected traffic scope.
