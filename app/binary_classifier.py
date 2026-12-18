"""Inference for the exported supervised autoencoder classification head."""

import numpy as np


class BinaryClassifier:
    classes_ = np.array(["BENIGN", "MALICIOUS"])

    def __init__(self, path, input_dimension, threshold):
        self.n_features_in_ = input_dimension
        self.threshold = float(threshold)
        if not 0 < self.threshold < 1:
            raise ValueError("Invalid binary classification threshold")

        with np.load(path, allow_pickle=False) as artifact:
            self.mean = artifact["mean"]
            self.scale = artifact["scale"]
            self.layers = [
                (artifact[f"weight_{i}"], artifact[f"bias_{i}"])
                for i in range(5)
            ]

        if self.mean.shape != (input_dimension,) or self.scale.shape != self.mean.shape:
            raise ValueError("Invalid scaler dimensions")
        if not np.isfinite(self.mean).all() or not np.isfinite(self.scale).all() or (self.scale <= 0).any():
            raise ValueError("Invalid scaler parameters")

        widths = (input_dimension, 32, 16, 8, 8, 1)
        for (weight, bias), in_width, out_width in zip(self.layers, widths, widths[1:]):
            if weight.shape != (out_width, in_width) or bias.shape != (out_width,):
                raise ValueError("Invalid binary classifier layer dimensions")
            if not np.isfinite(weight).all() or not np.isfinite(bias).all():
                raise ValueError("Invalid binary classifier parameters")

    def predict_proba(self, values):
        values = np.asarray(values, dtype=np.float32)
        values = np.sign(values) * np.log1p(np.abs(values))
        # StandardScaler performs these two operations in place for float32.
        values -= self.mean
        values /= self.scale
        np.clip(values, -10, 10, out=values)
        for weight, bias in self.layers[:-1]:
            values = np.maximum(values @ weight.T + bias, 0)
        weight, bias = self.layers[-1]
        logits = (values @ weight.T + bias).ravel()
        positive = np.exp(-np.logaddexp(0, -logits))
        return np.column_stack((1 - positive, positive))

    def predict(self, values):
        return self.labels_from_probabilities(self.predict_proba(values))

    def labels_from_probabilities(self, probabilities):
        return self.classes_[(probabilities[:, 1] >= self.threshold).astype(int)]
