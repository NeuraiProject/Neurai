// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2015 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_SPENTINDEX_H
#define NEURAI_SPENTINDEX_H

#include "addressindex.h"

struct CSpentIndexKey {
    uint256 txid;
    unsigned int outputIndex;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(txid);
        READWRITE(outputIndex);
    }

    CSpentIndexKey(uint256 t, unsigned int i) {
        txid = t;
        outputIndex = i;
    }

    CSpentIndexKey() {
        SetNull();
    }

    void SetNull() {
        txid.SetNull();
        outputIndex = 0;
    }

};

struct CSpentIndexValue {
    uint256 txid;
    unsigned int inputIndex;
    int blockHeight;
    CAmount satoshis;
    int addressType;
    std::vector<unsigned char> addressHash;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(txid);
        READWRITE(inputIndex);
        READWRITE(blockHeight);
        READWRITE(satoshis);
        READWRITE(addressType);
        if (addressType == DEST_INDEX_NONE) {
            // 1.0.7 stored a null uint160 for unclassified outputs.
            uint160 zero;
            READWRITE(zero);
            if (!zero.IsNull() || (!ser_action.ForRead() && !addressHash.empty()))
                throw std::ios_base::failure("Invalid unclassified spent destination");
            if (ser_action.ForRead()) addressHash.clear();
        } else if constexpr (ser_action.ForRead()) {
            ReadIndexPayload(s, addressType, addressHash);
        } else {
            WriteIndexPayload(s, addressType, addressHash);
        }
    }

    CSpentIndexValue(uint256 t, unsigned int i, int h, CAmount s, const CDestinationIndexData& addressData) {
        txid = t;
        inputIndex = i;
        blockHeight = h;
        satoshis = s;
        addressType = addressData.type;
        addressHash = addressData.payload;
    }

    CSpentIndexValue() {
        SetNull();
    }

    void SetNull() {
        txid.SetNull();
        inputIndex = 0;
        blockHeight = 0;
        satoshis = 0;
        addressType = 0;
        addressHash.clear();
    }

    bool IsNull() const {
        return txid.IsNull();
    }
};

struct CSpentIndexKeyCompare
{
    bool operator()(const CSpentIndexKey& a, const CSpentIndexKey& b) const {
        if (a.txid == b.txid) {
            return a.outputIndex < b.outputIndex;
        } else {
            return a.txid < b.txid;
        }
    }
};

#endif // NEURAI_SPENTINDEX_H
