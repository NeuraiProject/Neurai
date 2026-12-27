# Build this isolated profile in a separate, freshly configured source tree.
SELDON_ROOT := $(abs_top_srcdir)/contrib/privacypool/seldon
SELDON_LIB ?= $(SELDON_ROOT)/target/release/libneurai_seldon.a
ifneq ($(strip $(SELDON_LIBS)),)
$(error Configure a fresh tree with --with-seldon=lab for the isolated build)
endif
CPPFLAGS += -DENABLE_SELDON -DENABLE_SELDON_LAB -I$(SELDON_ROOT)/ipa/native -I$(SELDON_ROOT)/core/native
neuraid_LDADD += $(SELDON_LIB)
neuraid: $(SELDON_LIB)

# SQLite is optional. Berkeley DB stays available for both builds.
ifdef SQLITE_SRC
ifneq ($(strip $(SQLITE_LIBS)),)
$(error Select either --with-sqlite or SQLITE_SRC, not both)
endif
CPPFLAGS += -DENABLE_WALLET_SQLITE -I$(SQLITE_SRC)
neuraid_LDADD += seldon-sqlite.o
neuraid: seldon-sqlite.o
seldon-sqlite.o: $(SQLITE_SRC)/sqlite3.c $(SQLITE_SRC)/sqlite3.h
	$(CC) -std=c11 -O2 -fPIC -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION \
	    -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -c $< -o $@
endif
