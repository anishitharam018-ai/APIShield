"""Model-only test with made-up connections. Nothing is run or connected."""
import copy
import random

import numpy as np

from deep_learning import Autoencoder, dl_featurize

APPS = ["chrome.exe", "Code.exe", "msedge.exe", "OneDrive.exe"]


def app(name, folder="C:/Program Files/App/"):
    return {"name": name, "exe": folder + name}


def normal():
    port = random.choices([443, 80], weights=[9, 1])[0]
    return app(random.choice(APPS)), "8.8.8.8", port, random.randint(1, 15)


CASES = {
    "normal browsing": (app("chrome.exe"), "8.8.8.8", 443, 5),
    "odd port 4444": (app("chrome.exe"), "8.8.8.8", 4444, 1),
    "runs from Downloads": (app("tool.exe", "C:/Users/test/Downloads/"), "8.8.8.8", 443, 1),
    "fake svchost.exe": (app("svchost.exe", "C:/Users/test/Desktop/"), "8.8.8.8", 443, 1),
    "PowerShell online": (app("powershell.exe"), "8.8.8.8", 443, 1),
    "Remote Desktop port": (app("tool.exe"), "8.8.8.8", 3389, 1),
}

RUNS = 20
scores = {k: [] for k in CASES}
for seed in range(RUNS):
    random.seed(seed)
    model = Autoencoder(seed=seed)
    for _ in range(300):
        model.observe(dl_featurize(*normal()))
    for label, case in CASES.items():
        # test on a copy, so one case does not teach the model the next one
        score, _ = copy.deepcopy(model).observe(dl_featurize(*case))
        scores[label].append(score)

print("%-22s %-10s %s" % ("case", "avg score", "flagged (>=0.60)"))
for label, s in scores.items():
    print("%-22s %-10.2f %d/%d runs" % (label, np.mean(s), sum(v >= 0.6 for v in s), RUNS))