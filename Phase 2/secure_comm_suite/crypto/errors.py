"""Domain-specific errors raised by cryptographic modules."""


class CryptoError(Exception):
    """Base class for invalid cryptographic input or operation failures."""


class IntegrityError(CryptoError):
    """Ciphertext authentication or digest verification failed."""


class KeyLoadError(CryptoError):
    """A key could not be loaded or did not have the requested type."""


class KeyWrapError(CryptoError):
    """A wrapped symmetric key could not be unwrapped."""
