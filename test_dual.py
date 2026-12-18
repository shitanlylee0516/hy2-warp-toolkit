import copy
import google_route as g
from test_tcp import load


def strip_google_pair(cfg, idx):
    out = copy.deepcopy(cfg)
    del out['route']['rules'][idx:idx + 2]
    return out


def check_pair(cfg, v):
    cur, idx = g.cur_v(cfg)
    assert cur == v, (cur, v)
    rules = cfg['route']['rules']
    r_res = rules[idx]
    r_log = rules[idx + 1]
    assert r_res['action'] == 'resolve'
    expected_strat = 'ipv4_only' if v == 4 else 'ipv6_only'
    assert r_res['strategy'] == expected_strat, r_res['strategy']
    assert r_log['type'] == 'logical' and r_log['mode'] == 'and'
    sub = r_log['rules']
    cidrs = [x['ip_cidr'] for x in sub if 'ip_cidr' in x]
    suffixes = [x['domain_suffix'] for x in sub if 'domain_suffix' in x]
    expected_cidr = ['0.0.0.0/0'] if v == 4 else ['::/0']
    assert cidrs == [expected_cidr], cidrs
    assert suffixes and any('google' in s for s in suffixes[0]), suffixes


def test_ordinary(ordinary_google_rules):
    expected_exclusions = [
        "gemini.google.com",
        "aistudio.google.com",
        "accounts.google.com",
        "oauth2.googleapis.com",
        "www.google.com",
        "generativelanguage.googleapis.com",
        "cloudaicompanion.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "aisandbox-pa.googleapis.com",
        "alkalimakersuite-pa.clients6.google.com",
        "aida.googleapis.com",
        "antigravity.google.com",
        "antigravity-pa.googleapis.com",
    ]
    rules = ordinary_google_rules()
    assert len(rules) == 2

    resolve_rule, route_rule = rules
    assert resolve_rule["type"] == "logical"
    assert resolve_rule["mode"] == "and"
    assert resolve_rule["action"] == "resolve"
    assert resolve_rule["server"] == "security-local"
    assert resolve_rule["strategy"] == "prefer_ipv6"
    assert resolve_rule["rules"] == [
        {"network": "tcp"},
        {"domain_suffix": ["google.com", "googleapis.com"]},
        {"domain_suffix": expected_exclusions, "invert": True},
    ]

    assert route_rule["type"] == "logical"
    assert route_rule["mode"] == "and"
    assert route_rule["action"] == "route"
    assert route_rule["outbound"] == "warp-google"
    assert route_rule["rules"] == [
        {"network": "tcp"},
        {"domain_suffix": ["google.com", "googleapis.com"]},
        {"domain_suffix": expected_exclusions, "invert": True},
        {"ip_cidr": ["0.0.0.0/0", "::/0"]},
    ]


def test_youtube(fn):
    expected_domains = [
        "youtube.com",
        "youtu.be",
        "youtube-nocookie.com",
        "googlevideo.com",
        "ytimg.com",
        "ggpht.com",
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
        "youtubeembeddedplayer.googleapis.com",
        "youtube-nocookie.googleapis.com",
    ]
    rules = fn()
    assert isinstance(rules, list) and len(rules) == 3

    r0, r1, r2 = rules

    assert r0["network"] == "tcp"
    assert r0["domain_suffix"] == expected_domains
    assert r0["action"] == "resolve"
    assert r0["server"] == "security-local"
    assert r0["strategy"] == "ipv4_only"

    assert r1["type"] == "logical"
    assert r1["mode"] == "and"
    assert r1["rules"] == [
        {"network": "tcp", "domain_suffix": expected_domains},
        {"ip_cidr": ["0.0.0.0/0"]},
    ]
    assert r1["action"] == "route"
    assert r1["outbound"] == "warp-google"

    assert r2["network"] == "tcp"
    assert r2["domain_suffix"] == expected_domains
    assert r2["action"] == "reject"



def main():
    inst = load('install-hy2.sh')
    s = dict(
        domain='node.example.com',
        mode='domain',
        email='admin@example.com',
        port=443,
        password='test+/secret',
        token='a' * 48,
    )
    inst['ensure_tcp_state'](s)
    for key in ('config', 'tcp_config'):
        base = inst[key](s)
        snap = copy.deepcopy(base)
        v0, idx0 = g.cur_v(base)
        assert v0 in (4, 6)
        check_pair(base, v0)
        test_ordinary(inst['ordinary_google_rules'])
        test_youtube(inst['youtube_ipv4_rules'])
        assert base['route']['rules'][idx0-5:idx0-2] == inst['youtube_ipv4_rules']()
        assert base['route']['rules'][idx0-2:idx0] == g.ordinary_google_rules()

        other = 6 if v0 == 4 else 4
        c_other = g.convert(base, other)
        assert base == snap
        v1, idx1 = g.cur_v(c_other)
        assert (v1, idx1) == (other, idx0)
        check_pair(c_other, other)
        assert strip_google_pair(c_other, idx1) == strip_google_pair(base, idx0)

        c_back = g.convert(c_other, v0)
        v2, idx2 = g.cur_v(c_back)
        assert (v2, idx2) == (v0, idx0)
        check_pair(c_back, v0)
        assert c_back == base

        for bad in ({}, {'route': {}}, {'route': {'rules': []}}):
            for fn in (lambda x: g.cur_v(x), lambda x: g.convert(x, 4)):
                try:
                    fn(bad)
                    raise AssertionError('expected ValueError')
                except ValueError:
                    pass

        try:
            g.convert(base, 5)
            raise AssertionError('expected ValueError')
        except ValueError:
            pass

    print('OK')


if __name__ == '__main__':
    main()
