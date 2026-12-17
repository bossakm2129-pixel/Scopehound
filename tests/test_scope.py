from scopehound.models import Asset, AssetType, ProgramPolicy
from scopehound.scope import check_target
from scopehound.parser import classify_asset


def policy():
    return ProgramPolicy(
        in_scope=[
            Asset(value="app.example.com", type=AssetType.DOMAIN),
            Asset(value="*.example.com", type=AssetType.WILDCARD),
        ],
        out_of_scope=[Asset(value="help.example.com", type=AssetType.DOMAIN)],
    )


def test_exact_domain_allowed():
    assert check_target("app.example.com", policy()).allowed


def test_exclusion_wins():
    assert not check_target("help.example.com", policy()).allowed


def test_unknown_domain_denied():
    assert not check_target("evil.test", policy()).allowed


def test_wildcard_subdomain_allowed():
    assert check_target("shop.example.com", policy()).allowed


def test_apex_needs_review():
    d = check_target("example.com", policy())
    assert d.needs_review


def test_cidr_classification():
    assert classify_asset("192.0.2.0/24") == AssetType.CIDR
