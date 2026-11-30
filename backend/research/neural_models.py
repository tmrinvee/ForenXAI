"""Small CPU neural baselines with explicit weighted binary cross entropy."""
import numpy as np
import torch
from torch import nn
from sklearn.base import BaseEstimator, ClassifierMixin


class _Network(nn.Module):
    def __init__(self, kind, features):
        super().__init__()
        self.kind = kind
        if kind == 'mlp':
            self.net = nn.Sequential(nn.Linear(features, 32), nn.ReLU(), nn.Linear(32, 1))
        elif kind == 'cnn1d':
            self.conv = nn.Sequential(nn.Conv1d(1, 8, 3, padding=1), nn.ReLU(), nn.AdaptiveAvgPool1d(1))
            self.output = nn.Linear(8, 1)
        elif kind == 'lstm':
            self.recurrent = nn.LSTM(input_size=1, hidden_size=12, batch_first=True)
            self.output = nn.Linear(12, 1)
        else:
            raise ValueError(kind)

    def forward(self, x):
        if self.kind == 'mlp': return self.net(x).squeeze(-1)
        if self.kind == 'cnn1d': return self.output(self.conv(x.unsqueeze(1)).squeeze(-1)).squeeze(-1)
        output, _ = self.recurrent(x.unsqueeze(-1))
        return self.output(output[:, -1]).squeeze(-1)


class NeuralClassifier(ClassifierMixin, BaseEstimator):
    def __init__(self, kind='mlp', seed=42, epochs=6, batch_size=512, learning_rate=.001):
        self.kind, self.seed, self.epochs = kind, seed, epochs
        self.batch_size, self.learning_rate = batch_size, learning_rate

    def fit(self, x, y, sample_weight=None):
        torch.set_num_threads(1)
        torch.manual_seed(self.seed)
        x = torch.as_tensor(np.asarray(x, dtype=np.float32))
        y = torch.as_tensor(np.asarray(y, dtype=np.float32))
        w = torch.ones_like(y) if sample_weight is None else torch.as_tensor(np.asarray(sample_weight, dtype=np.float32))
        if set(y.tolist()) != {0.0, 1.0}: raise ValueError('Expected binary classes 0 and 1')
        self.classes_ = np.array([0, 1])
        self.network_ = _Network(self.kind, x.shape[1])
        optimizer = torch.optim.Adam(self.network_.parameters(), lr=self.learning_rate)
        loss = nn.BCEWithLogitsLoss(reduction='none')
        generator = torch.Generator().manual_seed(self.seed)
        self.network_.train()
        for _ in range(self.epochs):
            for batch in torch.randperm(len(x), generator=generator).split(self.batch_size):
                optimizer.zero_grad()
                value = (loss(self.network_(x[batch]), y[batch]) * w[batch]).mean()
                value.backward()
                optimizer.step()
        self.network_.eval()
        return self

    def predict_proba(self, x):
        x = torch.as_tensor(np.asarray(x, dtype=np.float32))
        with torch.no_grad():
            p = torch.sigmoid(self.network_(x)).numpy()
        return np.column_stack([1-p, p])

    def predict(self, x):
        return (self.predict_proba(x)[:, 1] >= .5).astype(int)
