# A tiny "vendor" module to demonstrate SCA scanning of local packages.
# This file purposely includes a vulnerability-like API (simulated).
def fetch_data(url):
    # simplistic fetch using urllib without validation (simulated old behavior)
    import urllib.request
    resp = urllib.request.urlopen(url)  # no timeout, no validation
    return resp.read()
