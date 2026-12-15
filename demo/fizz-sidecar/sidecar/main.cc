#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

#include "credential.h"
#include "files.h"
#include "nlohmann/json.hpp"

// Writes a file only its owner can read. The server credential holds the
// delegated credential's private key.
static void writePrivateFile(const std::string& path, const std::string& text) {
  ::unlink(path.c_str());
  int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  if (fd < 0) {
    throw std::runtime_error("open " + path + ": " + std::strerror(errno));
  }
  size_t written = 0;
  while (written < text.size()) {
    ssize_t n = ::write(fd, text.data() + written, text.size() - written);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      ::close(fd);
      throw std::runtime_error("write " + path + ": " + std::strerror(errno));
    }
    written += static_cast<size_t>(n);
  }
  if (::close(fd) != 0) {
    throw std::runtime_error("close " + path + ": " + std::strerror(errno));
  }
}

// Usage: main [output directory]. The directory defaults to the current one.
int main(int argc, char* argv[]) {
  const std::string outDir = argc > 1 ? argv[1] : ".";

  // Read certificate and key
  folly::ssl::X509UniquePtr certificate = sidecar::loadCertificate("fizz.crt");
  folly::ssl::EvpPkeyUniquePtr key = sidecar::loadPrivateKey("fizz.key");

  // Verify the certificate has delegated credential extension
  fizz::extensions::DelegatedCredentialUtils::checkExtensions(certificate);

  // Create certificate vector for OpenSSLSelfCertImpl
  std::vector<folly::ssl::X509UniquePtr> certChain;
  certChain.push_back(std::move(certificate));

  // Create parent certificate object
  auto parentCertificate = std::make_shared<
      fizz::openssl::OpenSSLSelfCertImpl<fizz::openssl::KeyType::P256>>(
      std::move(key), std::move(certChain));

  // Load key again.
  key = sidecar::loadPrivateKey("fizz.key");

  // How long to make the delegation valid for.
  std::chrono::seconds validitySeconds = std::chrono::hours(24 * 7);

  // Generate delegated credential
  auto [serverCredential, clientVerificationInfo] =
      sidecar::generateDelegatedCredential(std::move(parentCertificate),
                                           std::move(key), validitySeconds);

  // serialize server.
  nlohmann::json serverJson = nlohmann::json::object(
      {{"signatureScheme", serverCredential.signatureScheme},
       {"credentialPEM", serverCredential.credentialPEM}});

  writePrivateFile(outDir + "/fizz_server.json", serverJson.dump(2) + "\n");

  // Serialize client. service_name stays empty because the peer ignores it;
  // valid_time and expires_at must be the credential's real values, since the
  // peer compares both against the credential it is offered.
  nlohmann::json clientJson = nlohmann::json::object(
      {{"service_name", ""},
       {"valid_time", clientVerificationInfo.validTime},
       {"expected_verify_scheme", clientVerificationInfo.verifyScheme},
       {"public_key_der", clientVerificationInfo.publicKeyDer},
       {"expires_at", clientVerificationInfo.expiresAt}});

  std::ofstream client_file(outDir + "/fizz_client.json");
  client_file << clientJson.dump(2) << std::endl;
  client_file.close();

  return 0;
}
