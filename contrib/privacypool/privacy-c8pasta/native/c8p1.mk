# Build this isolated profile in a separate, freshly configured source tree.
C8P_ROOT := $(abs_top_srcdir)/contrib/privacypool/privacy-c8pasta
C8P_LIB ?= $(C8P_ROOT)/target/release/libneurai_c8p1.a
CPPFLAGS += -DENABLE_C8P1 -I$(C8P_ROOT)/ipa/native -I$(C8P_ROOT)/core/native
neuraid_LDADD += $(C8P_LIB)
neuraid: $(C8P_LIB)

# SQLite is optional. Berkeley DB stays available for both builds.
ifdef SQLITE_SRC
ifneq ($(strip $(SQLITE_LIBS)),)
$(error Select either --with-sqlite or SQLITE_SRC, not both)
endif
CPPFLAGS += -DENABLE_WALLET_SQLITE -I$(SQLITE_SRC)
neuraid_LDADD += c8p-sqlite.o
neuraid: c8p-sqlite.o
c8p-sqlite.o: $(SQLITE_SRC)/sqlite3.c $(SQLITE_SRC)/sqlite3.h
	$(CC) -std=c11 -O2 -fPIC -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION \
	    -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -c $< -o $@
endif
