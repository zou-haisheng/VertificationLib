#pragma once
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

class VertificationLib {
public:
    // 获取当前机器的综合指纹（经过哈希处理）
    static std::string GetCombinedFingerprint();

    // 分步获取（用于权重比对）
    static std::string GetMotherboardSerial();
    static std::string GetSystemDriveSerial();
    static std::string GetMachineGuid();
    static std::string SendHardwareIdToServer(std::string activate_key, std::string features, std::string serverIp, int port);
    static bool SaveLicenseToLocal(const std::string& licenseData);
    static std::string LoadLicenseFromLocal();
    static bool WinRsaVerify(const std::vector<unsigned char>& cipherText, const std::vector<unsigned char>& signature, const std::string& RSA_PUBLIC_KEY_B64);
    static std::string WinAesDecrypt(const std::vector<unsigned char>& cipherText);
    static bool VerifyAndLicense(const std::string& catchResponse, const std::string& localHardwareId, const std::string& RSA_PUBLIC_KEY_B64);
    static int VerificationUI(std::string serverIp, std::string features, int port, const std::string& RSA_PUBLIC_KEY_B64);

private:
    // 辅助函数：计算 SHA-256（这里用简单的哈希处理演示，实际可用 OpenSSL 替代）
    static std::string SimpleHash(const std::string& input);
    static std::string getSHA256(const std::string& input);
    static std::vector<unsigned char> ConvertPemPubKeyToBcryptBlob(std::string pubKeyB64);
    static void SplitLicense(const std::string& fullLicense, std::string& b64Cipher, std::string& b64Signature);
    static std::vector<unsigned char> Base64Decode(const std::string& b64String);
};