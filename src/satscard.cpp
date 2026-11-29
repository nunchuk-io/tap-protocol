#include "base58.h"
#include "support/cleanse.h"
#include "util/strencodings.h"
#include "tap_protocol/cktapcard.h"
#include "tap_protocol/hash_utils.h"
#include "tap_protocol/utils.h"
#include "bech32.h"

namespace tap_protocol {
using namespace bc_core;

static std::string render_address(const Bytes& pubkey, bool testnet = false) {
  const Bytes witprog = Hash160(pubkey);
  Bytes input{0};
  input.reserve(1 + witprog.size() * 8 / 5);
  bool ret = ConvertBits<8, 5, true>([&](int v) { input.push_back(v); },
                                     std::begin(witprog), std::end(witprog));
  if (!ret) {
    throw TapProtoException(TapProtoException::DEFAULT_ERROR,
                            "Render address error");
  }

  return bech32::Encode(bech32::Encoding::BECH32, testnet ? "tb" : "bc", input);
}

static auto recover_address(const json& status, const json& read,
                            const Bytes& my_nonce) {
  int slot = status["slots"][0];
  const json::binary_t card_nonce = status["card_nonce"];
  Bytes msg;
  msg.reserve(std::size(OPENDIME) + card_nonce.size() + my_nonce.size() + 1);
  msg.insert(std::end(msg), std::begin(OPENDIME), std::end(OPENDIME));
  msg.insert(std::end(msg), std::begin(card_nonce), std::end(card_nonce));
  msg.insert(std::end(msg), std::begin(my_nonce), std::end(my_nonce));
  msg.push_back(slot);
  if (msg.size() !=
      std::size(OPENDIME) + CARD_NONCE_SIZE + USER_NONCE_SIZE + 1) {
    throw TapProtoException(TapProtoException::INVALID_CARD,
                            "Invalid msg size " + std::to_string(msg.size()));
  }

  const auto& pubkey = RequireBytes(read, "pubkey", 33);
  if (!CT_sig_verify(pubkey, SHA256(msg), RequireBytes(read, "sig", 64))) {
    throw TapProtoException(TapProtoException::SIG_VERIFY_ERROR,
                            "Bad sig in recover_address");
  }

  const std::string expect = status["addr"];
  const std::string_view sv_expect(expect);

  const std::string_view left =
      sv_expect.substr(0, sv_expect.find_first_of('_'));
  const std::string_view right =
      sv_expect.substr(sv_expect.find_last_of('_') + 1);

  const std::string addr =
      render_address(pubkey, status.value("testnet", false));
  static constexpr int ADDR_TRIM = 12;

  if (!(left.size() == right.size() && left.size() == ADDR_TRIM &&
        addr.starts_with(left) && addr.ends_with(right))) {
    throw TapProtoException(TapProtoException::DEFAULT_ERROR,
                            "Corrupt response");
  }
  return std::make_pair(pubkey, addr);
};

static std::string EncodeSecret(const Bytes& privkey, bool is_testnet) {
  static constexpr unsigned char MAINNET_SECRET_KEY = 0x80;
  static constexpr unsigned char TESTNET_SECRET_KEY = 0xef;

  std::vector<unsigned char> data{is_testnet ? TESTNET_SECRET_KEY
                                             : MAINNET_SECRET_KEY};
  data.insert(std::end(data), std::begin(privkey), std::end(privkey));
  data.push_back(0x1);

  std::string ret = EncodeBase58Check(data);
  memory_cleanse(data.data(), data.size());
  return ret;
}

static auto verify_master_pubkey(const Bytes& pub, const Bytes& sig,
                                 const Bytes& chain_code, const Bytes& my_nonce,
                                 const Bytes& card_nonce) {
  if (card_nonce.size() != CARD_NONCE_SIZE ||
      my_nonce.size() != USER_NONCE_SIZE || chain_code.size() != 32) {
    throw TapProtoException(TapProtoException::INVALID_CARD,
                            "Invalid derivation response lengths");
  }
  Bytes msg;
  msg.reserve(std::size(OPENDIME) + card_nonce.size() + my_nonce.size() +
              chain_code.size());
  msg.insert(std::end(msg), std::begin(OPENDIME), std::end(OPENDIME));
  msg.insert(std::end(msg), std::begin(card_nonce), std::end(card_nonce));
  msg.insert(std::end(msg), std::begin(my_nonce), std::end(my_nonce));
  msg.insert(std::end(msg), std::begin(chain_code), std::end(chain_code));

  if (!CT_sig_verify(pub, SHA256(msg), sig)) {
    throw TapProtoException(TapProtoException::SIG_VERIFY_ERROR,
                            "Bad sig in verify_master_pubkey");
  }
  return pub;
};

static auto verify_derive_address(const Bytes& chain_code,
                                  const Bytes& master_pub, bool testnet) {
  auto pubkey = CT_bip32_derive(chain_code, master_pub, {0});
  return render_address(pubkey, testnet);
}

std::string Satscard::Slot::to_wif(bool testnet) const {
  if (privkey.size() != 32) {
    throw TapProtoException(TapProtoException::INVALID_PRIVKEY,
                            "Empty or invalid privkey length");
  }
  return EncodeSecret(privkey, testnet);
}

Satscard::Satscard(std::unique_ptr<Transport> transport)
    : CKTapCard(std::move(transport), false) {
  auto st = FirstLook();

  if (st.tapsigner) {
    throw TapProtoException(
        TapProtoException::INVALID_DEVICE,
        "Incorrect device type detected. Please try again.");
  }

  RenderActiveSlotAddress(st);
}

void Satscard::RenderActiveSlotAddress(const StatusResponse& status) {
  // Firmware 0.9.0 can authenticate the card, but cannot attest its deposit
  // key.
  if (status.addr.empty() || GetAppletVersion() == "0.9.0") {
    CKTapCard::CertificateCheck();
    return;
  }
  const auto nonce = json::binary_t(PickNonce());
  const auto read = Send({
      {"cmd", "read"},
      {"nonce", nonce},
  });
  auto [pubkey, addr] = recover_address(status, read, nonce);

  const auto my_nonce = json::binary_t(PickNonce());
  const auto& card_nonce = RequireBytes(read, "card_nonce", CARD_NONCE_SIZE);
  const json rr = Send({
      {"cmd", "derive"},
      {"nonce", my_nonce},
  });

  const auto& chain_code = RequireBytes(rr, "chain_code", 32);

  const Bytes master_pub = verify_master_pubkey(
      RequireBytes(rr, "master_pubkey", 33), RequireBytes(rr, "sig", 64),
      chain_code, my_nonce, card_nonce);

  std::string derived_addr =
      verify_derive_address(chain_code, master_pub, IsTestnet());
  if (addr != derived_addr) {
    throw TapProtoException(TapProtoException::DEFAULT_ERROR,
                            "Card did not derive address as expected");
  }
  CKTapCard::CertificateCheck(pubkey);
  render_address_ = std::move(addr);
  active_slot_pubkey_ = std::move(pubkey);
}

void Satscard::Update(const CKTapCard::StatusResponse& status) {
  if (status.slots.size() != 2 || status.slots[0] < 0 ||
      status.slots[0] > status.slots[1] || status.slots[1] < 1 ||
      status.slots[1] > 256 ||
      (status.slots[0] == status.slots[1] && !status.addr.empty())) {
    throw TapProtoException(TapProtoException::INVALID_SLOT,
                            "Invalid SATSCARD slots");
  }
  CKTapCard::Update(status);
  if (status.slots[0] != active_slot_ || status.addr != address_) {
    InvalidateCertificate();
  }
  active_slot_ = status.slots[0];
  num_slots_ = status.slots[1];
  address_ = status.addr;
  if (!IsCertsChecked()) {
    render_address_.clear();
    active_slot_pubkey_.clear();
    // FirstLook initializes the card identity after the initial status update.
    if (!GetIdent().empty()) RenderActiveSlotAddress(status);
  }
}

Satscard::Slot Satscard::Unseal(const std::string& cvc) {
  int target = active_slot_;
  const auto dump = Send({
      {"cmd", "dump"},
      {"slot", target},
  });
  if (auto used = dump.find("used"); used != std::end(dump) && !*used) {
    throw TapProtoException(TapProtoException::BAD_ARGUMENTS,
                            "Slot has not been used yet.");
  }
  if (auto sealed = dump.find("sealed"); sealed != std::end(dump) && !*sealed) {
    throw TapProtoException(TapProtoException::BAD_ARGUMENTS,
                            "Slot has already been unsealed.");
  }

  const auto [session_key, resp] = SendAuth(
      {
          {"cmd", "unseal"},
          {"slot", target},
      },
      {std::begin(cvc), std::end(cvc)});

  const Bytes privkey =
      XORBytes(RequireBytes(resp, "privkey", 32), session_key);
  const json::binary_t pubkey = CT_priv_to_pubkey(privkey);
  if (resp.at("slot") != target || RequireBytes(resp, "pubkey", 33) != pubkey ||
      (!active_slot_pubkey_.empty() && active_slot_pubkey_ != pubkey)) {
    throw TapProtoException(TapProtoException::INVALID_CARD,
                            "Inconsistent unsealed slot");
  }
  auto result = Slot{
      target,
      SlotStatus::UNSEALED,
      render_address(pubkey, IsTestnet()),
      privkey,
      pubkey,
      XORBytes(RequireBytes(resp, "master_pk", 32), session_key),
      RequireBytes(resp, "chain_code", 32),
  };

  // move to next slot 'unused' or used up
  active_slot_ = target + 1;
  address_.clear();
  render_address_.clear();
  active_slot_pubkey_.clear();
  InvalidateCertificate();

  return result;
}

Satscard::Slot Satscard::New(const Bytes& chain_code, const std::string& cvc) {
  int target = active_slot_;

  const auto dump = Send({
      {"cmd", "dump"},
      {"slot", target},
  });
  if (auto used = dump.find("used"); used != std::end(dump) && *used) {
    throw TapProtoException(
        TapProtoException::BAD_ARGUMENTS,
        "Slot has been used already. Unseal it, and move to next");
  }
  auto resp = CKTapCard::New(chain_code, cvc, target);
  InvalidateCertificate();
  auto st = Status();
  if (resp.slot != target || active_slot_ != target || st.addr.empty()) {
    throw TapProtoException(TapProtoException::INVALID_SLOT,
                            "Unexpected new slot");
  }
  return GetActiveSlot();
}

void Satscard::CertificateCheck() {
  if (!IsCertsChecked()) Status();
}

Satscard::Slot Satscard::GetSlot(int slot, const std::string& cvc) {
  if (slot >= num_slots_) {
    throw TapProtoException(TapProtoException::BAD_ARGUMENTS, "Invalid slot");
  }

  if (slot > active_slot_) {
    return Slot{
        slot,
        SlotStatus::UNUSED,
    };
  }

  if (slot == active_slot_) {
    return GetActiveSlot();
  }

  if (cvc.empty()) {
    // all slots < active_slot are unsealed
    auto dump = Send({
        {"cmd", "dump"},
        {"slot", slot},
    });

    return Slot{dump["slot"],
                SlotStatus::UNSEALED,
                std::move(dump["addr"]),
                {},
                dump.value("pubkey", json::binary_t{})};
  }

  auto [session_key, dump] = SendAuth(
      {
          {"cmd", "dump"},
          {"slot", slot},
      },
      {std::begin(cvc), std::end(cvc)});

  const auto& pubkey = RequireBytes(dump, "pubkey", 33);
  return Slot{
      dump.at("slot"),
      SlotStatus::UNSEALED,
      render_address(pubkey, IsTestnet()),
      XORBytes(RequireBytes(dump, "privkey", 32), session_key),
      pubkey,
      XORBytes(RequireBytes(dump, "master_pk", 32), session_key),
      RequireBytes(dump, "chain_code", 32),
  };
}

std::vector<Satscard::Slot> Satscard::ListSlots(const std::string& cvc,
                                                size_t limit) {
  std::vector<Satscard::Slot> result;
  result.reserve(limit);

  for (size_t slot = 0; slot < limit; ++slot) {
    result.push_back(GetSlot(slot, cvc));
  }

  return result;
}

Satscard::Slot Satscard::GetActiveSlot() const {
  if (GetActiveSlotStatus() == SlotStatus::SEALED && !IsCertsChecked()) {
    throw TapProtoException(TapProtoException::INVALID_CARD,
                            "Slot verification required");
  }
  if (active_slot_ == num_slots_) {
    throw TapProtoException(TapProtoException::INVALID_SLOT, "Card is used up");
  }
  return Slot{
      active_slot_, GetActiveSlotStatus(), render_address_,
      {},           active_slot_pubkey_,
  };
}

int Satscard::GetNumSlots() const noexcept { return num_slots_; }
int Satscard::GetActiveSlotIndex() const noexcept { return active_slot_; }

Satscard::SlotStatus Satscard::GetActiveSlotStatus() const noexcept {
  if (active_slot_ == num_slots_) {
    return SlotStatus::UNSEALED;
  }

  if (address_.empty()) {
    return SlotStatus::UNUSED;
  }

  return SlotStatus::SEALED;
}

bool Satscard::HasUnusedSlots() const noexcept {
  return (GetActiveSlotStatus() == SlotStatus::UNUSED) ||
         (active_slot_ + 1 < num_slots_);
}

bool Satscard::IsUsedUp() const noexcept {
  return (active_slot_ == num_slots_) ||
         (active_slot_ == num_slots_ - 1 &&
          GetActiveSlotStatus() == SlotStatus::UNSEALED);
}

bool Satscard::NeedSetup() const noexcept {
  return GetActiveSlotStatus() == SlotStatus::UNUSED;
}

}  // namespace tap_protocol
