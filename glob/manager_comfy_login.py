import asyncio
import ipaddress
import logging
import secrets
import ssl

import jwt
from cryptography import x509

from manager_login import Pending, Refused

ISSUER = 'https://cloud.comfy.org'
AUDIENCE = 'comfy-instance'
NONCE_SECONDS = 60
CLOCK_LEEWAY_SECONDS = 300
REQUIRED_CLAIMS = ['iss', 'aud', 'exp', 'email', 'instance_origin', 'nonce']
THE_NONCE_BOUNDS_THE_AGE_OF_A_TOKEN = {'verify_iat': False}


def names_in_certificate(path):
    try:
        with open(path, 'rb') as file:
            served = x509.load_pem_x509_certificates(file.read())[0]
        names = served.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (OSError, ValueError, x509.ExtensionNotFound):
        return frozenset()
    return frozenset([*map(str.lower, names.get_values_for_type(x509.DNSName)), *map(str, names.get_values_for_type(x509.IPAddress))])


def _is_name_of_every_machine(name):
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return name == 'localhost' or name.endswith('.localhost')


def _origin(name, port):
    host = f'[{name}]' if ':' in name else name
    return f'https://{host}' if port == 443 else f'https://{host}:{port}'


def served_origins(certificate_names, port, on_loopback):
    return {_origin(name, port) for name in certificate_names if on_loopback or not _is_name_of_every_machine(name)}


def _is_served(origin, served):
    scheme, _, host = origin.partition('://')
    wildcard = f'{scheme}://*.{host.partition(".")[2]}'
    return origin in served or wildcard in served


def _failed(status, error, why):
    logging.warning(f'[ComfyUI-Manager] A login with a Comfy account failed ({error}): {why}')
    return Refused(status, error)


class ComfyLogin:
    def __init__(self, accounts, certificate_names, offline):
        self.accounts = accounts
        self.certificate_names = certificate_names
        self.offline = offline
        self.nonces = Pending(NONCE_SECONDS)
        self.cloud_keys = jwt.PyJWKClient(f'{ISSUER}/.well-known/jwks.json', timeout=10, ssl_context=ssl.create_default_context())

    def begin(self):
        if not self.accounts:
            raise Refused(403, 'no_allowed_account')
        if self.offline:
            raise Refused(403, 'network_mode_offline')
        browser, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.nonces.add(browser, nonce)
        return browser, nonce

    def _verified_claims(self, token):
        try:
            key = self.cloud_keys.get_signing_key_from_jwt(token)
        except (jwt.PyJWKClientConnectionError, OSError, ValueError) as e:
            raise _failed(502, 'comfy_cloud_unreachable', f'{type(e).__name__}: {e}')
        except jwt.PyJWTError as e:
            raise _failed(403, 'token_invalid', type(e).__name__)
        try:
            return jwt.decode(token, key, algorithms=['ES256'], issuer=ISSUER, audience=AUDIENCE, leeway=CLOCK_LEEWAY_SECONDS,
                              options={'require': REQUIRED_CLAIMS, **THE_NONCE_BOUNDS_THE_AGE_OF_A_TOKEN})
        except jwt.ExpiredSignatureError as e:
            raise _failed(403, 'token_expired', type(e).__name__)
        except jwt.PyJWTError as e:
            raise _failed(403, 'token_invalid', type(e).__name__)

    async def finish(self, token, browser, port, on_loopback):
        nonce = self.nonces.take(browser)
        if nonce is None:
            raise Refused(409, 'no_nonce')
        claims = await asyncio.to_thread(self._verified_claims, token)
        if claims['nonce'] != nonce:
            raise Refused(409, 'no_nonce')
        served = served_origins(self.certificate_names, port, on_loopback)
        if not _is_served(claims['instance_origin'], served):
            raise Refused(403, 'address_not_served', addresses=sorted(origin for origin in served if '*' not in origin))
        account = claims['email'].strip().lower()
        if account not in self.accounts:
            raise Refused(403, 'account_not_allowed', account=claims['email'])
        return account
