from mcp_firewall.auth import ApiKeyRecord, InMemoryCredentialStore
from mcp_firewall.config import get_settings
from mcp_firewall.security import generate_api_key, hash_api_key


def test_api_key_round_trip():
    settings = get_settings()
    store = InMemoryCredentialStore()
    api_key = generate_api_key()
    key_hash = hash_api_key(api_key, settings.api_key_pepper)

    store.add(ApiKeyRecord(
        key_hash=key_hash,
        tenant_id="tenant-a",
        principal_id="agent-a",
        principal_type="agent",
        scopes=["gateway:evaluate"],
    ))

    record = store.verify(api_key)

    assert record is not None
    assert record.tenant_id == "tenant-a"
    assert record.scopes == ["gateway:evaluate"]

