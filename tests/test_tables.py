"""Listes d'adresses servies au pfSense (alias « URL Table »)."""
from app import main
from tests.test_logout import CLIENT, bench, connect, https  # noqa: F401


def url(name, k=None):
    return f"/internal/tables/{name}.txt?k={main.tables_token() if k is None else k}"


def test_sans_jeton_ou_mauvais_jeton_introuvable(bench):
    assert bench.get("/internal/tables/uac.txt", headers=https()).status_code == 404
    assert bench.get(url("uac", "faux"), headers=https()).status_code == 404


def test_liste_du_campus_suit_les_sessions(bench):
    # jamais vide : l'adresse de remplissage est toujours la
    assert bench.get(url("uac"), headers=https()).text == "192.0.2.1\n"
    connect(bench)
    r = bench.get(url("uac"), headers=https())
    assert r.text == f"{CLIENT}\n192.0.2.1\n" and r.headers["cache-control"] == "no-store"
    bench.get("/logout", headers=https())
    assert bench.get(url("uac"), headers=https()).text == "192.0.2.1\n"


def test_campus_inconnu(bench):
    assert bench.get(url("nulle-part"), headers=https()).status_code == 404


def test_liste_de_mesure(bench):
    assert bench.get(url("_test"), headers=https()).text == "10.250.0.1\n"

    async def size(key):
        return "3" if key == "tabletest:size" else None

    main.authz._redis.get = size
    assert bench.get(url("_test"), headers=https()).text == \
        "10.250.0.1\n10.250.0.2\n10.250.0.3\n"


def test_adresses_fictives_valides_et_uniques():
    import ipaddress
    ips = main.fake_addresses(10000)
    assert len(set(ips)) == 10000
    for ip in ips:
        ipaddress.ip_address(ip)
