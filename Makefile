.PHONY: install test docs gate

install:
	python -m pip install -e .

test:
	python -m pytest -m "not slow and not external" tests

docs:
	sphinx-build -b html -W --keep-going docs docs/_build/html

gate:
	python -m quam.scenarios.regression
