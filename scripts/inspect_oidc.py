#!/usr/bin/env python3
"""Display non-secret claims for IAM setup; never print the bearer token.

This is a diagnostic for GitHub-hosted workflows. Decoding does not validate a
JWT signature and must never be repurposed as application authentication.
"""
import base64
import json
import os
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen


def main():
    endpoint = urlsplit(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"])
    if endpoint.scheme != "https" or not (endpoint.hostname or "").endswith(".actions.githubusercontent.com"):
        raise SystemExit("Unexpected GitHub OIDC token request endpoint")
    query = dict(parse_qsl(endpoint.query))
    query["audience"] = "sts.amazonaws.com"
    url = urlunsplit((endpoint.scheme, endpoint.netloc, endpoint.path, urlencode(query), endpoint.fragment))
    request = Request(url, headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    with urlopen(request, timeout=15) as response:
        token = json.load(response)["value"]
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    safe = {key: claims.get(key) for key in ("iss", "sub", "aud", "repository", "repository_id", "repository_owner_id")}
    print(json.dumps(safe, indent=2))


if __name__ == "__main__":
    main()

