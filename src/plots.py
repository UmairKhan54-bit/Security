import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from src.data_io import TARGET_COL


def make_eda_figure(df: pd.DataFrame) -> plt.Figure:
    fig, axes = plt.subplots(2, 2, figsize=(11, 7))
    fig.tight_layout(pad=3.0)
    counts = df[TARGET_COL].value_counts().sort_index()
    axes[0, 0].bar(["Normal (0)", "Attack (1)"], [counts.get(0, 0), counts.get(1, 0)])
    axes[0, 0].set_title("Class Balance")
    protocols = df["protocol"].value_counts()
    axes[0, 1].bar(protocols.index, protocols.values)
    axes[0, 1].set_title("Protocol Distribution")
    axes[1, 0].hist(np.log1p(df["requests_per_min"].clip(lower=0)), bins=25)
    axes[1, 0].set_title("log1p(Requests / Min)")
    normal = df.loc[df[TARGET_COL] == 0, "error_rate"].dropna()
    attack = df.loc[df[TARGET_COL] == 1, "error_rate"].dropna()
    axes[1, 1].boxplot([normal, attack], labels=["Normal", "Attack"])
    axes[1, 1].set_title("Error Rate by Class")
    return fig


def make_cm_figure(cm: np.ndarray, title: str) -> plt.Figure:
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_title(title)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center")
    fig.colorbar(im, ax=ax, fraction=0.046)
    fig.tight_layout()
    return fig
