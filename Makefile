.PHONY: verify
verify:
	python -m vexis.verify_raw
	python -m pytest -q
	for n in notebooks/L0_0*.ipynb; do \
	  jupyter nbconvert --to notebook --execute --ExecutePreprocessor.kernel_name=python3 $$n --output /tmp/out_$$(basename $$n) >/dev/null 2>&1 \
	  && echo "OK   $$n" || { echo "FAIL $$n"; exit 1; }; \
	done
