package=sqlite
$(package)_version=3.55.0
$(package)_download_path=https://www.sqlite.org/2026
$(package)_file_name=sqlite-amalgamation-3550000.zip
$(package)_sha256_hash=c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782

define $(package)_extract_cmds
  echo "$($(package)_sha256_hash)  $($(package)_source)" > .source.hash && \
  $(build_SHA256SUM) -c .source.hash && \
  python3 -m zipfile -e $($(package)_source) . && \
  cp sqlite-amalgamation-3550000/sqlite3.c sqlite-amalgamation-3550000/sqlite3.h .
endef

define $(package)_build_cmds
  $($(package)_cc) $($(package)_cflags) $($(package)_cppflags) -std=c11 -fPIC \
    -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0 \
    -DSQLITE_DEFAULT_MEMSTATUS=0 -c sqlite3.c -o sqlite3.o && \
  $($(package)_ar) crs libsqlite3.a sqlite3.o
endef

define $(package)_stage_cmds
  mkdir -p $($(package)_staging_prefix_dir)/include $($(package)_staging_prefix_dir)/lib && \
  cp sqlite3.h $($(package)_staging_prefix_dir)/include/ && \
  cp libsqlite3.a $($(package)_staging_prefix_dir)/lib/
endef
