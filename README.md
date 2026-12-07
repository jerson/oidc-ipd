# OIDC IDP

## Local Docker image

```sh
make images-build
docker run --rm -p 8080:8080 -e OIDC_ISSUER=http://localhost:8080 ghcr.io/jerson/oidc-ipd:main
```

To use a different tag, run `make images-build IMAGE=oidc-ipd:dev`.

## ID token signing

The mock defaults to ML-DSA-44 ID tokens for `/authorize` requests with
`response_type=code` and a nonce. Other requests and access tokens use RS256.
Set the optional `OIDC_POST_QUANTUM_ENABLED=false` environment variable at
startup to use RS256 for all ID tokens. With Docker, add
`-e OIDC_POST_QUANTUM_ENABLED=false` to the run command.

For HTTPS deployments, set `OIDC_ISSUER` to the identity provider's public
HTTPS URL so discovery advertises the correct endpoints.

When post-quantum signing is enabled, discovery advertises both algorithms and
`/jwks.json` publishes the ML-DSA-44 public key as an
[`AKP` JWK](https://www.rfc-editor.org/rfc/rfc9964.html#section-3).
