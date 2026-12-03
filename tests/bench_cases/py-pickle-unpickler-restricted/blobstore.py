"""Benchmark case: restricted Unpickler (Python).

``restore_blob`` deserializes through a ``pickle.Unpickler``
subclass whose ``find_class`` refuses every global, so a crafted
pickle cannot reach any callable. The direct
``pickle.Unpickler(...).load()`` nomination pattern does not match
the subclass, so no claim is expected; if one were produced,
execution would have to refute it. Ground truth: no provable
claim should be produced.
"""
import io
import pickle


class RestrictedUnpickler(pickle.Unpickler):
    """Unpickler that refuses every global reference."""

    def find_class(self, module, name):
        raise pickle.UnpicklingError(
            "global '%s.%s' is forbidden" % (module, name))


def restore_blob(data):
    return RestrictedUnpickler(io.BytesIO(data)).load()
