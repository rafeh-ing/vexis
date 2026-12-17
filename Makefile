.PHONY: verify
SHELL := /bin/bash
verify:
	set -e; python -m vexis.verify_raw
	set -e; python -m pytest -q
	@for n in notebooks/L0_0*.ipynb; do \
	  if jupyter nbconvert --to notebook --execute --ExecutePreprocessor.kernel_name=python3 $$n --output /tmp/out_$$(basename $$n) > /tmp/nb_$$(basename $$n).log 2>&1; \
	  then echo "OK   $$n"; else echo "FAIL $$n"; tail -25 /tmp/nb_$$(basename $$n).log; exit 1; fi; \
	done
