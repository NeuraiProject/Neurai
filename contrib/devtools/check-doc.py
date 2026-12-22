#!/usr/bin/env python3
# Copyright (c) 2015-2016 The Bitcoin Core developers
# Copyright (c) 2017-2020 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

'''
This checks if all command line args are documented.
Return value is 0 to indicate no error.

Author: @MarcoFalke
'''

from pathlib import Path
from subprocess import check_output
import re
import sys

REGEX_ARG = re.compile(r'(?:map(?:Multi)?Args(?:\.count\(|\[)|Get(?:Bool)?Arg\()\"(\-[^\"]+?)\"')
REGEX_DOC = re.compile(r'HelpMessageOpt\(\"(\-[^\"=]+?)(?:=|\")')
# Deprecated and compatibility flags accepted by older configurations.
# -gen is still read by getgenerate (which documents it), but does not
# enable mining at startup. The former replacement options can only be off.
SET_DOC_OPTIONAL = {
    '-rpcssl', '-benchmark', '-h', '-help', '-socks', '-tor', '-debugnet',
    '-whitelistalwaysrelay', '-prematurewitness', '-walletprematurewitness',
    '-promiscuousmempoolflags', '-blockminsize', '-dbcrashratio', '-forcecompactdb',
    '-usehd', '-mempoolreplacement', '-walletrbf', '-gen',
}


def main():
    root = Path(check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    files = check_output(["git", "ls-files", "-z", "--", "src/*.cpp", "src/*.h"], cwd=root)
    used, documented = set(), set()
    for entry in files.split(b"\0"):
        path = root / entry.decode()
        if not path.is_file() or {"test", "bench"} & set(path.relative_to(root).parts):
            continue
        source = path.read_text(encoding="utf-8")
        used.update(REGEX_ARG.findall(source))
        documented.update(REGEX_DOC.findall(source))
    missing = used - documented - SET_DOC_OPTIONAL
    unknown = documented - used
    print("Args used        :", len(used))
    print("Args documented  :", len(documented))
    print("Args undocumented:", len(missing), sorted(missing))
    print("Args unknown     :", len(unknown), sorted(unknown))
    return bool(missing)


if __name__ == "__main__":
    sys.exit(main())
