"""Explicit research adapter for a *locally trusted*, evaluated nine-class run.

This module is not wired into desktop analysis. Before activation the application
must establish and verify real extractor parity, add model-appropriate SHAP, and
test the whole PCAP pipeline on each operating system. File hashes establish
integrity relative to a trusted freeze; they do not make pickle files safe or
validate the underlying data, labels, extractor or scientific claims.
"""
from __future__ import annotations

import hashlib
import json
import platform
from pathlib import Path

import numpy as np
import pandas as pd

CLASSES = ('Benign', 'DoS', 'DDoS', 'Reconnaissance', 'Brute Force', 'Exploit', 'Web Attack', 'MITM', 'Exfiltration')
FAMILIES = {'random_forest', 'xgboost', 'mlp', 'cnn1d', 'lstm'}
# Neural architecture below was verified against this exact research source.
NETWORK_SOURCE_SHA256 = 'd64dd8bc20b2e400e972fb0f78eb8be64a9c70e6ee428ca20f90d5f68533bb60'


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def _checked_file(run: Path, name: str, expected: str) -> Path:
    if not isinstance(name, str) or Path(name).name != name:
        raise ValueError('Artifact name must be a filename in the run directory')
    path = run / name
    if not path.is_file() or _sha256(path) != expected:
        raise ValueError(f'Frozen artifact missing or hash mismatch: {name}')
    return path


def _network(kind: str, n_features: int, n_classes: int):
    # Must stay architecture-identical to research.multiclass_benchmark.Network.
    import torch
    from torch import nn

    class Network(nn.Module):
        def __init__(self):
            super().__init__()
            self.kind = kind
            if kind == 'mlp':
                self.net = nn.Sequential(nn.Linear(n_features, 64), nn.ReLU(), nn.Linear(64, n_classes))
            elif kind == 'cnn1d':
                self.conv = nn.Sequential(nn.Conv1d(1, 16, 3, padding=1), nn.ReLU(), nn.AdaptiveAvgPool1d(1))
                self.output = nn.Linear(16, n_classes)
            elif kind == 'lstm':
                self.recurrent = nn.LSTM(input_size=1, hidden_size=16, batch_first=True)
                self.output = nn.Linear(16, n_classes)
            else:
                raise ValueError(f'Unsupported neural family: {kind}')

        def forward(self, x):
            if self.kind == 'mlp':
                return self.net(x)
            if self.kind == 'cnn1d':
                return self.output(self.conv(x.unsqueeze(1)).squeeze(-1))
            y, _ = self.recurrent(x.unsqueeze(-1))
            return self.output(y[:, -1])

    return Network()


class NineClassAdapter:
    """Predict from a frozen run using its exact feature and preprocessing order.

    The expected freeze SHA-256 and extractor fingerprint must come from a
    separate trusted record, not from the artifact directory being checked.
    This adapter does not determine whether that extractor is correct or whether
    a user-provided fingerprint actually describes the extractor that ran.
    """

    def __init__(self, run_dir, manifest_path, *, expected_frozen_sha256,
                 extractor_fingerprint, trust_local_artifacts=False):
        if not trust_local_artifacts:
            raise ValueError('Explicit trust_local_artifacts=True is required; pickle artifacts can execute code')
        self.run = Path(run_dir).resolve()
        frozen_path = _checked_file(self.run, 'frozen.json', expected_frozen_sha256)
        frozen = json.loads(frozen_path.read_text(encoding='utf-8'))
        manifest_path = Path(manifest_path).resolve()
        if _sha256(manifest_path) != frozen['manifest_sha256']:
            raise ValueError('Manifest hash differs from frozen run')
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        if manifest.get('extractor') != extractor_fingerprint:
            raise ValueError('Runtime extractor fingerprint differs from the training extractor')
        for split in ('test', 'external'):
            result_path = self.run / f'{split}_results.json'
            if not result_path.is_file():
                raise ValueError(f'Frozen {split} evaluation must be completed before considering deployment')
            result = json.loads(result_path.read_text(encoding='utf-8'))
            if (result.get('frozen_sha256') != expected_frozen_sha256
                    or result.get('selected') != frozen.get('selected')
                    or frozen.get('selected') not in result.get('models', {})):
                raise ValueError(f'{split} evaluation does not identify this frozen selection and its results')
        config = frozen['configuration']
        self.features = config['features']
        if (not isinstance(self.features, list) or not self.features or
                any(not isinstance(x, str) or not x for x in self.features) or
                len(self.features) != len(set(self.features)) or self.features != manifest.get('feature_order')):
            raise ValueError('Feature schema differs from the frozen manifest or is invalid')
        if config['classes'] != list(CLASSES):
            raise ValueError('Frozen model does not have the required nine-class schema')
        self.classes = CLASSES
        selected = frozen['selected']
        record = frozen['models'][selected]
        self.family = record['family']
        if self.family not in FAMILIES:
            raise ValueError('Unsupported model family')
        if self.family in ('mlp', 'cnn1d', 'lstm') and frozen.get('model_implementation_sha256') != NETWORK_SOURCE_SHA256:
            raise ValueError('Neural model implementation differs from the verified adapter architecture')
        self.selected = selected
        self.batch_size = int(config['batch_size'])
        if self.batch_size < 1:
            raise ValueError('Invalid batch size')
        import sklearn
        versions = {'python': platform.python_version(), 'numpy': np.__version__,
                    'pandas': pd.__version__, 'scikit_learn': sklearn.__version__}
        if self.family == 'xgboost':
            import xgboost
            versions['xgboost'] = xgboost.__version__
        if self.family in ('mlp', 'cnn1d', 'lstm'):
            import torch
            versions['torch'] = torch.__version__
        mismatch = [key for key, version in versions.items() if frozen['versions'].get(key) != version]
        if mismatch:
            raise ValueError(f'Frozen runtime version mismatch: {mismatch}')
        pre_path = _checked_file(self.run, 'preprocessing.npz', frozen['preprocessor_sha256'])
        with np.load(pre_path, allow_pickle=False) as pre:
            self.median, self.mean, self.scale = (np.asarray(pre[k], dtype=np.float64) for k in ('median', 'mean', 'scale'))
        for values in (self.median, self.mean, self.scale):
            if values.shape != (len(self.features),) or not np.isfinite(values).all():
                raise ValueError('Invalid frozen preprocessing arrays')
        if np.any(self.scale <= 0):
            raise ValueError('Frozen scaling factors must be positive')
        model_path = _checked_file(self.run, record['file'], record['sha256'])
        if self.family == 'random_forest':
            import joblib
            self.model = joblib.load(model_path)  # Only for a locally trusted run.
            if not np.array_equal(self.model.classes_, np.arange(len(CLASSES))):
                raise ValueError('Random Forest class order differs from frozen schema')
        elif self.family == 'xgboost':
            import xgboost
            self.model = xgboost.XGBClassifier()
            self.model.load_model(model_path)
        else:
            import torch
            self.model = _network(self.family, len(self.features), len(CLASSES))
            self.model.load_state_dict(torch.load(model_path, map_location='cpu', weights_only=True))
            self.model.eval()

    def predict(self, dataframe: pd.DataFrame):
        """Return exact preprocessing inputs, class probabilities and labels.

        No explainability is implied: desktop SHAP currently supports only its
        legacy XGBoost model, and needs an adapter for this selected model.
        """
        if not isinstance(dataframe, pd.DataFrame) or dataframe.empty:
            raise ValueError('Flow dataframe must not be empty')
        if not dataframe.columns.is_unique:
            raise ValueError('Duplicate flow feature columns')
        missing = [name for name in self.features if name not in dataframe.columns]
        if missing:
            raise ValueError(f'Missing required flow features: {missing}')
        raw = dataframe[self.features].apply(pd.to_numeric, errors='raise').replace([np.inf, -np.inf], np.nan)
        arr = raw.to_numpy(dtype=np.float64)
        arr = np.where(np.isnan(arr), self.median, arr)
        scaled = np.asarray((arr - self.mean) / self.scale, dtype=np.float32)
        if not np.isfinite(scaled).all():
            raise ValueError('Model input is not finite')
        if self.family in ('random_forest', 'xgboost'):
            probs = np.asarray(self.model.predict_proba(scaled), dtype=np.float64)
        else:
            import torch
            batches = []
            with torch.no_grad():
                for start in range(0, len(scaled), self.batch_size):
                    logits = self.model(torch.from_numpy(scaled[start:start + self.batch_size]))
                    batches.append(torch.softmax(logits, dim=1).cpu().numpy())
            probs = np.concatenate(batches).astype(np.float64)
        if (probs.shape != (len(dataframe), len(CLASSES)) or not np.isfinite(probs).all()
                or np.any(probs < 0) or np.any(probs > 1)
                or not np.allclose(probs.sum(axis=1), 1, atol=1e-5, rtol=0)):
            raise ValueError('Model returned invalid nine-class probabilities')
        ids = np.argmax(probs, axis=1)
        return {'classes': self.classes, 'predicted_class': [self.classes[i] for i in ids],
                'probabilities': probs, 'feature_frame': raw, 'scaled_matrix': scaled,
                'model_family': self.family, 'selected': self.selected}
