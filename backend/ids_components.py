import numpy as np
from sklearn.base import BaseEstimator, clone
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import OneHotEncoder, StandardScaler, FunctionTransformer
from sklearn.model_selection import train_test_split
from sklearn.feature_selection import SelectorMixin, SelectKBest, SequentialFeatureSelector, f_classif
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.inspection import permutation_importance

CATEGORICAL = ["Proto", "Flags"]


def log1p_clip(a):
    return np.log1p(np.clip(a, 0, None))


def build_preprocessor(X_ref, columns):
    """Imputation, log1p for skewed columns, scaling, one-hot. Skew is detected on X_ref only."""
    cat = [c for c in columns if c in CATEGORICAL]
    num = [c for c in columns if c not in cat]
    skew, nuniq = X_ref[num].skew().abs(), X_ref[num].nunique()
    skewed = [c for c in num if skew[c] > 2 and nuniq[c] > 2 and X_ref[c].min() >= 0]
    regular = [c for c in num if c not in skewed]
    parts = []
    if skewed:
        parts.append(("skewed", Pipeline([
            ("imputer", SimpleImputer(strategy="median", add_indicator=True)),
            ("log", FunctionTransformer(log1p_clip, feature_names_out="one-to-one")),
            ("scaler", StandardScaler())]), skewed))
    if regular:
        parts.append(("regular", Pipeline([
            ("imputer", SimpleImputer(strategy="median", add_indicator=True)),
            ("scaler", StandardScaler())]), regular))
    if cat:
        parts.append(("cat", Pipeline([
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="infrequent_if_exist",
                                     min_frequency=20, sparse_output=False))]), cat))
    return ColumnTransformer(parts, remainder="drop", verbose_feature_names_out=False)


class QuasiConstantFilter(SelectorMixin, BaseEstimator):
    def __init__(self, threshold=0.995):
        self.threshold = threshold
    def fit(self, X, y=None):
        X = np.asarray(X)
        share = np.array([np.unique(X[:, j], return_counts=True)[1].max() / len(X) for j in range(X.shape[1])])
        self.support_ = share < self.threshold
        if not self.support_.any():
            self.support_[:] = True
        self.n_features_in_ = X.shape[1]
        return self
    def _get_support_mask(self):
        return self.support_


class CorrelationFilter(SelectorMixin, BaseEstimator):
    def __init__(self, threshold=0.95):
        self.threshold = threshold
    def fit(self, X, y=None):
        X = np.asarray(X)
        with np.errstate(all="ignore"):
            corr = np.nan_to_num(np.abs(np.corrcoef(X, rowvar=False)))
        keep = np.ones(X.shape[1], dtype=bool)
        for i in range(X.shape[1]):
            if keep[i]:
                keep[np.where(corr[i, i + 1:] > self.threshold)[0] + i + 1] = False
        self.support_ = keep
        self.n_features_in_ = X.shape[1]
        return self
    def _get_support_mask(self):
        return self.support_


class PermutationSelector(SelectorMixin, BaseEstimator):
    def __init__(self, k=15, n_repeats=3, n_estimators=60, random_state=42):
        self.k, self.n_repeats, self.n_estimators, self.random_state = k, n_repeats, n_estimators, random_state
    def fit(self, X, y):
        X, y = np.asarray(X), np.asarray(y)
        Xa, Xb, ya, yb = train_test_split(X, y, test_size=0.3, stratify=y, random_state=self.random_state)
        rf = RandomForestClassifier(n_estimators=self.n_estimators, class_weight="balanced",
                                    n_jobs=-1, random_state=self.random_state).fit(Xa, ya)
        self.importances_ = permutation_importance(
            rf, Xb, yb, scoring="f1_macro", n_repeats=self.n_repeats,
            max_samples=min(1.0, 5000 / len(Xb)), random_state=self.random_state).importances_mean
        mask = np.zeros(X.shape[1], dtype=bool)
        mask[np.argsort(self.importances_)[::-1][:min(self.k, X.shape[1])]] = True
        self.support_ = mask
        self.n_features_in_ = X.shape[1]
        return self
    def _get_support_mask(self):
        return self.support_


class PrefilteredSFS(SelectorMixin, BaseEstimator):
    def __init__(self, k=10, pre_k=25, cv=3, random_state=42):
        self.k, self.pre_k, self.cv, self.random_state = k, pre_k, cv, random_state
    def fit(self, X, y):
        X = np.asarray(X)
        idx = SelectKBest(f_classif, k=min(self.pre_k, X.shape[1])).fit(X, y).get_support(indices=True)
        est = LogisticRegression(class_weight="balanced", max_iter=300,
                                 random_state=self.random_state)
        sfs = SequentialFeatureSelector(est, n_features_to_select=max(1, min(self.k, len(idx) - 1)),
                                        scoring="f1_macro", cv=self.cv, n_jobs=-1).fit(X[:, idx], y)
        mask = np.zeros(X.shape[1], dtype=bool)
        mask[idx[sfs.get_support()]] = True
        self.support_ = mask
        self.n_features_in_ = X.shape[1]
        return self
    def _get_support_mask(self):
        return self.support_


class VotingSelector(SelectorMixin, BaseEstimator):
    def __init__(self, selectors=None, min_votes=3):
        self.selectors, self.min_votes = selectors, min_votes
    def fit(self, X, y):
        X = np.asarray(X)
        votes = sum(clone(s).fit(X, y).get_support().astype(int) for _, s in self.selectors)
        self.votes_ = votes
        mask = votes >= self.min_votes
        self.support_ = mask if mask.any() else votes == votes.max()
        self.n_features_in_ = X.shape[1]
        return self
    def _get_support_mask(self):
        return self.support_