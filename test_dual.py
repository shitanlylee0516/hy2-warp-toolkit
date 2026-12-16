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
