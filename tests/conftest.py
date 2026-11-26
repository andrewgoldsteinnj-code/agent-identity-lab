import pytest

from issuer.issuer import DEFAULT_AUDIENCE, DEFAULT_ISSUER, Issuer
from issuer.keys import generate_signing_key


@pytest.fixture
def signing_key():
    return generate_signing_key()


@pytest.fixture
def issuer(signing_key):
    return Issuer(signing_key=signing_key)


@pytest.fixture
def verify_kwargs(issuer):
    return {"jwks": issuer.jwks(), "issuer": DEFAULT_ISSUER, "audience": DEFAULT_AUDIENCE}
