// Copyright (c) 2023 The Zcash developers
// Copyright (c) 2026 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_PRIMITIVES_SAPLING_H
#define ZCASH_PRIMITIVES_SAPLING_H

#include "amount.h"
#include "streams.h"
#include "streams_rust.h"
#include "zcash/Proof.hpp"

#include <rust/bridge.h>

#include <limits>

/**
 * The Sapling component of an authorized transaction.
 */
class SaplingBundle
{
private:
    /// An optional Sapling bundle.
    /// Memory is allocated by Rust.
    rust::Box<sapling::SaplingBundle> inner;

    friend class SaplingV4Reader;
public:
    SaplingBundle() : inner(sapling::none_bundle()) {}

    SaplingBundle(rust::Box<sapling::SaplingBundle>&& bundle) : inner(std::move(bundle)) {}

    SaplingBundle(SaplingBundle&& bundle) : inner(std::move(bundle.inner)) {}

    SaplingBundle(const SaplingBundle& bundle) :
        inner(bundle.inner->box_clone()) {}

    SaplingBundle& operator=(SaplingBundle&& bundle)
    {
        if (this != &bundle) {
            inner = std::move(bundle.inner);
        }
        return *this;
    }

    SaplingBundle& operator=(const SaplingBundle& bundle)
    {
        if (this != &bundle) {
            inner = bundle.inner->box_clone();
        }
        return *this;
    }

    const sapling::SaplingBundle& GetDetails() const {
        return *inner;
    }

    /// @brief Only for tests.
    /// @return A mutable reference to the Sapling bundle.
    sapling::SaplingBundle& GetDetailsMut() {
        return *inner;
    }

    size_t RecursiveDynamicUsage() const {
        return inner->recursive_dynamic_usage();
    }

    template<typename Stream>
    void Serialize(Stream& s) const {
        try {
            inner->serialize_v5(*ToRustStream(s));
        } catch (const std::exception& e) {
            throw std::ios_base::failure(e.what());
        }
    }

    template<typename Stream>
    void Unserialize(Stream& s) {
        try {
            inner = sapling::parse_v5_bundle(*ToRustStream(s));
        } catch (const std::exception& e) {
            throw std::ios_base::failure(e.what());
        }
    }

    /// Returns true if this contains a Sapling bundle, or false if there is no
    /// Sapling component.
    bool IsPresent() const { return inner->is_present(); }

    /// Returns the net value entering or exiting the Sapling pool as a result of this
    /// bundle.
    CAmount GetValueBalance() const {
        return inner->value_balance_zat();
    }

    /// Checks the bundle against Sapling-specific consensus rules, and queues its
    /// authorization for validation.
    ///
    /// Returns `false` if the bundle doesn't satisfy the checked consensus rules. This
    /// `BatchValidator` can continue to be used regardless, but some or all of the proofs
    /// and signatures from this bundle may have already been added to the batch even if
    /// it fails other consensus rules.
    ///
    /// `sighash` must be for the transaction this bundle is within.
    ///
    /// If this batch was configured to not cache the results, then if the bundle was in
    /// the global bundle validity cache, it will have been removed (and this method will
    /// return `true`).
    bool QueueAuthValidation(
        sapling::BatchValidator& batch, const uint256& sighash) const
    {
        return batch.check_bundle(inner->box_clone(), sighash.GetRawBytes());
    }

    const size_t GetSpendsCount() const {
        return inner->num_spends();
    }

    const size_t GetOutputsCount() const {
        return inner->num_outputs();
    }

    const std::vector<uint256> GetNullifiers() const {
        const auto spends = inner->spends();
        std::vector<uint256> result;
        result.reserve(spends.size());
        for (const auto& spend : spends) {
            result.push_back(uint256::FromRawBytes(spend.nullifier()));
        }
        return result;
    }

    void FinishBundleAssembly(
        rust::Box<sapling::BundleAssembler> assembler,
        std::array<unsigned char, 64> bindingSig)
    {
        inner = sapling::finish_bundle_assembly(std::move(assembler), bindingSig);
        return;
    }
};

/**
 * Reader for the Sapling components of a v4 transaction, excluding binding signature.
 */
class SaplingV4Reader
{
private:
    rust::Box<sapling::BundleAssembler> inner;
    bool hasSapling;
public:
    SaplingV4Reader(bool hasSapling) :
        inner(sapling::new_bundle_assembler()), hasSapling(hasSapling) {}

    template<typename Stream>
    void Serialize(Stream& s) const {
        throw std::ios_base::failure("Can't write Sapling bundles with SaplingV4Reader");
    }

    template<typename Stream>
    void Unserialize(Stream& s) {
        try {
            inner = sapling::parse_v4_components(*ToRustStream(s), hasSapling);
        } catch (const std::exception& e) {
            throw std::ios_base::failure(e.what());
        }
    }

    bool HaveActions() const { return inner->have_actions(); }

    SaplingBundle FinishBundleAssembly(
        std::array<unsigned char, 64> bindingSig)
    {
        SaplingBundle bundle;
        bundle.inner = sapling::finish_bundle_assembly(std::move(inner), bindingSig);
        return bundle;
    }
};

/**
 * Writer for the Sapling components of a v4 transaction, excluding binding signature.
 */
class SaplingV4Writer
{
private:
    const SaplingBundle& bundle;
    bool hasSapling;
public:
    // The fixed wire lengths of a v4 spend and output record, used to count a
    // bundle's size without serializing it. The Rust serializer writes them
    // from its own constants, and src/rust/src/sapling_protocol/sapling_bundle.rs
    // fails to compile if those stop adding up to these totals.
    //! cv, anchor, nullifier, rk, proof and spend authorization signature.
    static constexpr size_t SPEND_V4_SIZE = 32 + 32 + 32 + 32 + libzcash::GROTH_PROOF_SIZE + 64;
    //! cv, cmu, ephemeral key, note ciphertext, outgoing ciphertext and proof.
    static constexpr size_t OUTPUT_V4_SIZE = 32 + 32 + 32 + 580 + 80 + libzcash::GROTH_PROOF_SIZE;
    static_assert(SPEND_V4_SIZE == 384, "change the Sapling v4 spend size in sapling_bundle.rs to match");
    static_assert(OUTPUT_V4_SIZE == 948, "change the Sapling v4 output size in sapling_bundle.rs to match");

    SaplingV4Writer(const SaplingBundle& bundle, bool hasSapling) :
        bundle(bundle), hasSapling(hasSapling) {}

    template<typename Stream>
    void Serialize(Stream& s) const {
        try {
            bundle.GetDetails().serialize_v4_components(*ToRustStream(s), hasSapling);
        } catch (const std::exception& e) {
            throw std::ios_base::failure(e.what());
        }
    }

    void Serialize(CSizeComputer& s) const {
        if (!hasSapling) {
            // Preserve the serializer's rejection of a bundle in a transaction
            // format without Sapling fields, including its exception message.
            if (bundle.IsPresent()) Serialize<CSizeComputer>(s);
            return;
        }

        // Counting fixed-length records does not require compressing value
        // commitments or writing their payloads.
        constexpr size_t spendSize = SPEND_V4_SIZE;
        constexpr size_t outputSize = OUTPUT_V4_SIZE;
        const auto spends = bundle.GetSpendsCount();
        const auto outputs = bundle.GetOutputsCount();
        const size_t overhead = 8 + GetSizeOfCompactSize(spends) + GetSizeOfCompactSize(outputs);
        const auto maximum = std::numeric_limits<size_t>::max();
        if (spends > (maximum - overhead) / spendSize) {
            throw std::ios_base::failure("Sapling v4 serialized size overflow");
        }
        const auto spendBytes = spends * spendSize;
        if (outputs > (maximum - overhead - spendBytes) / outputSize) {
            throw std::ios_base::failure("Sapling v4 serialized size overflow");
        }
        const auto size = overhead + spendBytes + outputs * outputSize;
        if (size > maximum - s.size()) {
            throw std::ios_base::failure("Sapling v4 serialized size overflow");
        }
        s.seek(size);
    }

    template<typename Stream>
    void Unserialize(Stream& s) {
        throw std::ios_base::failure("Can't read Sapling bundles with SaplingV4Writer");
    }
};

#endif // ZCASH_PRIMITIVES_SAPLING_H
