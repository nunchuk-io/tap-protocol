#include <algorithm>
#include <secp256k1.h>
#include <secp256k1_ecdh.h>
#include <secp256k1_recovery.h>
#include "pubkey.h"
#include "tap_protocol/secp256k1_utils.h"
#include "tap_protocol/utils.h"

namespace tap_protocol {

static constexpr int EC_PRIVATE_KEY_LEN = 32;
static constexpr int EC_PUBLIC_KEY_LEN = 33;
static constexpr int SHA256_LEN = 32;
static constexpr int EC_SIGNATURE_RECOVERABLE_LEN = 65;
static constexpr int EC_SIGNATURE_LEN = 64;

static secp256k1_context* get_secp256k1_context() {
  struct ContextHolder {
    secp256k1_context* ctx;
    ContextHolder() {
      const auto seed = RandomBytes(32);
      ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN |
                                     SECP256K1_CONTEXT_VERIFY);
      if (!secp256k1_context_randomize(ctx, seed.data())) {
        secp256k1_context_destroy(ctx);
        throw TapProtoException(TapProtoException::DEFAULT_ERROR,
                                "secp256k1 context randomization failed");
      }
    }
    ContextHolder(const ContextHolder&) = delete;
    ContextHolder& operator=(const ContextHolder&) = delete;
    ~ContextHolder() { secp256k1_context_destroy(ctx); }
  };
  static ContextHolder context_holder;
  return context_holder.ctx;
}

std::pair<Bytes, Bytes> CT_pick_keypair() {
  Bytes priv = RandomBytes(EC_PRIVATE_KEY_LEN), pub(EC_PUBLIC_KEY_LEN);
  secp256k1_pubkey ecpub;

  if (!secp256k1_ec_pubkey_create(get_secp256k1_context(), &ecpub,
                                  priv.data())) {
    throw TapProtoException(TapProtoException::PICK_KEY_PAIR_FAIL,
                            "CT_pick_keypair fail pubkey create");
  }

  size_t output_len = pub.size();
  if (!secp256k1_ec_pubkey_serialize(get_secp256k1_context(), pub.data(),
                                     &output_len, &ecpub,
                                     SECP256K1_EC_COMPRESSED)) {
    throw TapProtoException(TapProtoException::PICK_KEY_PAIR_FAIL,
                            "CT_pick_keypair fail pubkey serialize");
  }

  return {priv, pub};
}

Bytes CT_ecdh(const Bytes& pubkey, const Bytes& privkey) {
  if (privkey.size() != EC_PRIVATE_KEY_LEN || pubkey.empty()) {
    throw TapProtoException(TapProtoException::ECDH_FAIL,
                            "Invalid ECDH key length");
  }
  Bytes result(SHA256_LEN);
  secp256k1_pubkey ecpub;

  if (!secp256k1_ec_pubkey_parse(get_secp256k1_context(), &ecpub, pubkey.data(),
                                 pubkey.size())) {
    throw TapProtoException(TapProtoException::ECDH_FAIL,
                            "CT_ecdh fail pubkey parse");
  }

  if (!secp256k1_ecdh(get_secp256k1_context(), result.data(), &ecpub,
                      privkey.data(), nullptr, nullptr)) {
    throw TapProtoException(TapProtoException::ECDH_FAIL, "CT_ecdh fail ecdh");
  }

  return result;
}

Bytes CT_sig_to_pubkey(const Bytes& digest, const Bytes& sig) {
  if (digest.size() != SHA256_LEN ||
      sig.size() != EC_SIGNATURE_RECOVERABLE_LEN || sig.front() < 27 ||
      sig.front() > 42) {
    throw TapProtoException(TapProtoException::SIG_TO_PUBKEY_FAIL,
                            "Invalid digest or recoverable signature");
  }
  Bytes result(EC_PUBLIC_KEY_LEN);
  const int rec_id = (sig.front() - 27) % 4;
  secp256k1_ecdsa_recoverable_signature ecsig;

  if (!secp256k1_ecdsa_recoverable_signature_parse_compact(
          get_secp256k1_context(), &ecsig, sig.data() + 1, rec_id)) {
    throw TapProtoException(
        TapProtoException::SIG_TO_PUBKEY_FAIL,
        "CT_sig_to_pubkey fail ecdsa recoverable signature");
  }

  secp256k1_pubkey ecpub;
  if (!secp256k1_ecdsa_recover(get_secp256k1_context(), &ecpub, &ecsig,
                               digest.data())) {
    throw TapProtoException(TapProtoException::SIG_TO_PUBKEY_FAIL,
                            "CT_sig_to_pubkey fail ecdsa recover");
  }

  size_t output_len = result.size();
  if (!secp256k1_ec_pubkey_serialize(get_secp256k1_context(), result.data(),
                                     &output_len, &ecpub,
                                     SECP256K1_EC_COMPRESSED)) {
    throw TapProtoException(TapProtoException::SIG_TO_PUBKEY_FAIL,
                            "CT_sig_to_pubkey ec pubkey serialize");
  }

  return result;
}

bool CT_sig_verify(const Bytes& pubkey, const Bytes& msg, const Bytes& sig) {
  if (msg.size() != SHA256_LEN || sig.size() != EC_SIGNATURE_LEN ||
      pubkey.size() != EC_PUBLIC_KEY_LEN)
    return false;

  secp256k1_ecdsa_signature ecsig;
  if (!secp256k1_ecdsa_signature_parse_compact(get_secp256k1_context(), &ecsig,
                                               sig.data())) {
    return false;
  }
  secp256k1_pubkey ecpub;
  if (!secp256k1_ec_pubkey_parse(get_secp256k1_context(), &ecpub, pubkey.data(),
                                 pubkey.size())) {
    return false;
  }

  if (!secp256k1_ecdsa_verify(get_secp256k1_context(), &ecsig, msg.data(),
                              &ecpub)) {
    return false;
  }
  return true;
}

Bytes CT_priv_to_pubkey(const Bytes& privkey) {
  if (privkey.size() != EC_PRIVATE_KEY_LEN) {
    throw TapProtoException(TapProtoException::INVALID_PRIVKEY,
                            "Invalid private key length");
  }
  secp256k1_pubkey ecpub;
  if (!secp256k1_ec_pubkey_create(get_secp256k1_context(), &ecpub,
                                  privkey.data())) {
    throw TapProtoException(TapProtoException::DEFAULT_ERROR,
                            "CT_priv_to_pubkey fail pubkey create");
  }
  Bytes output(EC_PUBLIC_KEY_LEN);
  size_t output_len = output.size();
  if (!secp256k1_ec_pubkey_serialize(get_secp256k1_context(), output.data(),
                                     &output_len, &ecpub,
                                     SECP256K1_EC_COMPRESSED)) {
    throw TapProtoException(TapProtoException::DEFAULT_ERROR,
                            "CT_priv_to_pubkey fail pubkey serialize");
  }
  return output;
}

Bytes CT_bip32_derive(const Bytes& chain_code, const Bytes& master_pub,
                      const std::vector<uint32_t>& path) {
  static const bc_core::ECCVerifyHandle verify_handle;
  bc_core::CExtPubKey ckey{};
  if (chain_code.size() != ckey.chaincode.size() ||
      master_pub.size() != EC_PUBLIC_KEY_LEN) {
    throw TapProtoException(TapProtoException::BAD_ARGUMENTS,
                            "Invalid BIP32 key or chain code length");
  }
  ckey.pubkey.Set(std::begin(master_pub), std::end(master_pub));
  if (!ckey.pubkey.IsFullyValid()) {
    throw TapProtoException(TapProtoException::INVALID_PUBKEY,
                            "Invalid BIP32 public key");
  }
  std::copy(chain_code.begin(), chain_code.end(), ckey.chaincode.begin());
  for (auto p : path) {
    if (p >= HARDENED || !ckey.Derive(ckey, p)) {
      throw TapProtoException(TapProtoException::MALFORMED_BIP32_PATH,
                              "Cannot derive child public key");
    }
  }
  return {std::begin(ckey.pubkey), std::end(ckey.pubkey)};
}

}  // namespace tap_protocol
