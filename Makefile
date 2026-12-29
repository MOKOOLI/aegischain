.PHONY: test fmt-check clean

test:
	forge test -vvv

fmt-check:
	forge fmt --check

clean:
	forge clean
