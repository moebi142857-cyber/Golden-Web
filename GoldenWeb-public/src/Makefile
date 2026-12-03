CXX      = g++
CXXFLAGS = -std=c++17 -O2 -Wall -pthread
HDRS     = money.h asset.h crypto.h json.h store.h signing.h hubidentity.h relaysig.h \
           http.h httpclient.h tlsclient.h transport.h \
           weave.h edgenode.h leader.h meshledger.h meshbft.h meshnet.h webcommon.h

# libsodium is loaded at run time with dlopen, so the only link dependency is libdl.
LDLIBS   = -ldl

# Hub pin: gwnode and gwverify refuse to run without a trusted hub public key.
#   make PIN=<64 hex>      builds the key in (it cannot be changed with --pin afterwards)
#   Without it, the key must be given with --pin at run time.
ifdef PIN
CXXFLAGS += -DGW_HUB_PIN='"$(PIN)"'
endif

# Chain pin: gwwallet signs only for one chain ID.
#   make CHAIN=<chain ID>  builds it in (a different --chain is refused)
#   Without it, --chain is required at run time.
ifdef CHAIN
CXXFLAGS += -DGW_CHAIN_ID='"$(CHAIN)"'
endif

# Optional: PostgreSQL storage backend (needs libpq).
#   make PG=1
ifdef PG
CXXFLAGS += -DGW_POSTGRES $(shell pkg-config --cflags libpq 2>/dev/null)
LDLIBS   += $(shell pkg-config --libs libpq 2>/dev/null || echo -lpq)
endif

PROGRAMS = gwnode gwwallet gwverify
TOOLS    = tlsprobe
TESTS    = meshbfttest

.PHONY: all check sim clean release
all: $(PROGRAMS) $(TOOLS) $(TESTS)

gwnode: nodemain.cpp $(HDRS)
	$(CXX) $(CXXFLAGS) nodemain.cpp -o gwnode $(LDLIBS)
gwwallet: wallet.cpp $(HDRS)
	$(CXX) $(CXXFLAGS) wallet.cpp -o gwwallet $(LDLIBS)
gwverify: verify.cpp $(HDRS)
	$(CXX) $(CXXFLAGS) verify.cpp -o gwverify $(LDLIBS)
tlsprobe: tlsprobe.cpp $(HDRS)
	$(CXX) $(CXXFLAGS) tlsprobe.cpp -o tlsprobe $(LDLIBS)
meshbfttest: meshbfttest.cpp $(HDRS)
	$(CXX) $(CXXFLAGS) meshbfttest.cpp -o meshbfttest $(LDLIBS)

check: $(TESTS)
	./meshbfttest

# Official release binaries: both pins are required, and everything is rebuilt with them.
#   make release PIN=<hub public key> CHAIN=<chain ID>
release:
	@echo "$(PIN)" | grep -Eq '^[0-9a-fA-F]{64}$$' || { echo "release needs PIN=<64-hex hub public key>"; exit 1; }
	@echo "$(CHAIN)" | grep -Eq '^gw-[0-9a-f]{32}$$' || { echo "release needs CHAIN=<chain ID, gw- followed by 32 hex digits>"; exit 1; }
	rm -f $(PROGRAMS)
	$(MAKE) $(PROGRAMS) PIN=$(PIN) CHAIN=$(CHAIN)

# JavaScript model of the ledger and consensus rules (needs Node.js)
sim:
	cd ../tools/websim && node mesh_sim.js && node stateroot_check.js

clean:
	rm -f $(PROGRAMS) $(TOOLS) $(TESTS)
