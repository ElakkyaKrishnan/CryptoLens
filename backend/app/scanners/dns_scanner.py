import ipaddress

import dns.exception
import dns.resolver


def lookup_caa(host):
    # The standard says to check the name itself, then climb to its parents
    try:
        ipaddress.ip_address(host)
        return {'checked': False, 'note': 'Host is an IP address, so DNS records do not apply'}
    except ValueError:
        pass

    labels = host.strip('.').split('.')
    for start in range(len(labels) - 1):
        name = '.'.join(labels[start:])
        try:
            answer = dns.resolver.resolve(name, 'CAA', lifetime=5)
            return {
                'checked': True,
                'found_at': name,
                'records': [record.to_text() for record in answer],
            }
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.DNSException as exc:
            return {'checked': False, 'error': str(exc)[:300]}
    return {'checked': True, 'found_at': None, 'records': []}