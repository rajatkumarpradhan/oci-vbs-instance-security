.PHONY: test audit fmt tf-init tf-test

test:
	python3 -m unittest discover -s tests -v

audit:
	python3 -m vbs_audit.cli samples/scan-config.json

fmt:
	cd terraform/environments/dev && terraform fmt -check -recursive ../..

tf-init:
	cd terraform/environments/dev && terraform init -backend=false -input=false

tf-test: tf-init
	cd terraform/environments/dev && terraform test
