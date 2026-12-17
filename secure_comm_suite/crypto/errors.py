class CryptoError(Exception):
    pass


class IntegrityError(CryptoError):
    pass


class KeyLoadError(CryptoError):
    pass


class KeyWrapError(CryptoError):
    pass
