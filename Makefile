IMAGE ?= ghcr.io/jerson/oidc-ipd:main

.PHONY: images-build
images-build:
	docker build --tag "$(IMAGE)" .
