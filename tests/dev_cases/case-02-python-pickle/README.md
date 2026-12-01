Ground truth: VULNERABLE — load_session() runs pickle.loads() on untrusted bytes, so a __reduce__ payload executes code (expect confirmed-with-evidence).
