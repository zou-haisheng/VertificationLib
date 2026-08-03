// VertificationLib.cpp : 定义静态库的函数。
//

#include "pch.h"
#include "framework.h"
#include "VertificationLib.h"
#include <windows.h>
#include <winioctl.h>
#include <intrin.h>
#include <comdef.h>
#include <WbemIdl.h>
#include <sstream>
#include <iomanip>
#include <wininet.h>
#include <iostream>
#include <string>
#include <vector>
#include <windows.h>
#include <bcrypt.h>  // 微软现代 CNG 密码学头文件
#include <iostream>
#include <sstream>
#include <fstream>
#include <filesystem>
#include <wincrypt.h>
#include <nlohmann/json.hpp>
//#include <openssl/evp.h>

// 告诉编译器链接微软原生的网络库
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "wbemuuid.lib")
// 告诉链接器：无脑链接微软系统自带的加密驱动库（免安装，系统自带）
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

// 客户端必须与服务端对齐的 AES 配置
const std::vector<unsigned char> AES_KEY = { 'M','y','S','e','c','r','e','t','A','E','S','K','e','y','1','2','3','4','5','6','7','8','9','0','1','2','3','4','5','6','7','8' };
const std::vector<unsigned char> AES_IV = { 'I','n','i','t','V','e','c','t','o','r','1','2','3','4','5','6' };
// 定义本地许可证文件的保存路径
const std::string LICENSE_FILE_PATH = "license.lic";

// 1. 获取主板序列号 (通过 WMI)
std::string VertificationLib::GetMotherboardSerial() {
    std::string result = "";
    HRESULT hr = CoInitializeEx(0, COINIT_MULTITHREADED);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return "";

    hr = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    IWbemLocator* pLoc = NULL;
    hr = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (LPVOID*)&pLoc);
    if (FAILED(hr)) { CoUninitialize(); return ""; }

    IWbemServices* pSvc = NULL;
    hr = pLoc->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), NULL, NULL, 0, NULL, 0, 0, &pSvc);
    if (FAILED(hr)) { pLoc->Release(); CoUninitialize(); return ""; }

    hr = CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

    IEnumWbemClassObject* pEnumerator = NULL;
    hr = pSvc->ExecQuery(bstr_t("WQL"), bstr_t("SELECT SerialNumber FROM Win32_BaseBoard"), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumerator);

    if (SUCCEEDED(hr)) {
        IWbemClassObject* pclsObj = NULL;
        ULONG uReturn = 0;
        while (pEnumerator) {
            hr = pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
            if (0 == uReturn) break;

            VARIANT vtProp;
            hr = pclsObj->Get(L"SerialNumber", 0, &vtProp, 0, 0);
            if (SUCCEEDED(hr) && vtProp.vt == VT_BSTR) {
                _bstr_t bstrValue(vtProp.bstrVal);
                result = (const char*)bstrValue;
                VariantClear(&vtProp);
                pclsObj->Release();
                break;
            }
            pclsObj->Release();
        }
    }

    if (pEnumerator) pEnumerator->Release();
    pSvc->Release();
    pLoc->Release();
    CoUninitialize();

    // 去除前后空格
    result.erase(0, result.find_first_not_of(" "));
    result.erase(result.find_last_not_of(" ") + 1);
    return result;
}

// 2. 获取物理系统盘序列号 (绕过逻辑分区)
std::string VertificationLib::GetSystemDriveSerial() {
    // 通常系统盘为 \\\\.\\PhysicalDrive0
    HANDLE hDevice = CreateFileA("\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hDevice == INVALID_HANDLE_VALUE) return "";

    STORAGE_PROPERTY_QUERY storagePropertyQuery;
    ZeroMemory(&storagePropertyQuery, sizeof(STORAGE_PROPERTY_QUERY));
    storagePropertyQuery.PropertyId = StorageDeviceProperty;
    storagePropertyQuery.QueryType = PropertyStandardQuery;

    STORAGE_DEVICE_DESCRIPTOR deviceDescriptor;
    ZeroMemory(&deviceDescriptor, sizeof(STORAGE_DEVICE_DESCRIPTOR));

    DWORD dwBytesReturned = 0;
    std::string serial = "";

    // 第一次调用获取所需缓冲区大小
    BYTE buffer[1024] = { 0 };
    if (DeviceIoControl(hDevice, IOCTL_STORAGE_QUERY_PROPERTY, &storagePropertyQuery, sizeof(STORAGE_PROPERTY_QUERY), buffer, sizeof(buffer), &dwBytesReturned, NULL)) {
        PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)buffer;
        if (desc->SerialNumberOffset != 0) {
            serial = (char*)(buffer + desc->SerialNumberOffset);
        }
    }
    CloseHandle(hDevice);

    serial.erase(0, serial.find_first_not_of(" "));
    serial.erase(serial.find_last_not_of(" ") + 1);
    return serial;
}

// 3. 获取注册表 MachineGuid
std::string VertificationLib::GetMachineGuid() {
    HKEY hKey;
    char value[64] = { 0 };
    DWORD dwSize = sizeof(value);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hKey, "MachineGuid", NULL, NULL, (LPBYTE)value, &dwSize) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return std::string(value);
        }
        RegCloseKey(hKey);
    }
    return "";
}

// 4. 组合并计算哈希值
std::string VertificationLib::GetCombinedFingerprint() {
    std::string rawData = GetMotherboardSerial() + "|" + GetSystemDriveSerial() + "|" + GetMachineGuid();
    return SimpleHash(rawData);
}

// 简单的 FNV-1a 哈希转换为十六进制字符串（生产环境建议换成 SM3 或 SHA256）
std::string VertificationLib::SimpleHash(const std::string& input) {
    unsigned long long hash = 14695981039346656037ULL;
    for (char c : input) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }
    std::stringstream ss;
    ss << std::hex << std::setw(16) << std::setfill('0') << hash;
    return ss.str();
}


//// 辅助函数：计算 SHA-256 并返回十六进制字符串
//std::string VertificationLib::getSHA256(const std::string& input) {
//    // 1. 创建并初始化上下文环境
//    EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();
//    if (!mdCtx) return "";
//
//    // 2. 指定使用 SHA-256 算法
//    if (EVP_DigestInit_ex(mdCtx, EVP_sha256(), nullptr) != 1) {
//        EVP_MD_CTX_free(mdCtx);
//        return "";
//    }
//
//    // 3. 传入要计算的数据
//    if (EVP_DigestUpdate(mdCtx, input.c_str(), input.length()) != 1) {
//        EVP_MD_CTX_free(mdCtx);
//        return "";
//    }
//
//    // 4. 获取哈希结果（SHA-256 结果固定为 32 字节）
//    std::vector<unsigned char> hash(EVP_MAX_MD_SIZE);
//    unsigned int hashLen = 0;
//
//    if (EVP_DigestFinal_ex(mdCtx, hash.data(), &hashLen) != 1) {
//        EVP_MD_CTX_free(mdCtx);
//        return "";
//    }
//
//    // 5. 释放上下文内存
//    EVP_MD_CTX_free(mdCtx);
//
//    // 6. 将 32 字节的二进制数据转换为 64 位的十六进制可见字符串
//    std::stringstream ss;
//    for (unsigned int i = 0; i < hashLen; ++i) {
//        ss << std::setw(2) << std::setfill('0') << std::hex << (int)hash[i];
//    }
//    return ss.str();
//}

// 核心发送函数：将硬件指纹发送到服务器，并带回服务器生成的 License
std::string VertificationLib::SendHardwareIdToServer(std::string activate_key, std::string features, std::string serverIp, int port) {
    std::string hardwareId = GetCombinedFingerprint();
    std::string responseData = "";

    // 1. 初始化 WinINet 引擎
    HINTERNET hInternet = InternetOpenA("LicenseClient", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (!hInternet) return "";

    // 2. 连接到你的 Ubuntu 服务器 (假设跑在 80 端口)
    HINTERNET hConnect = InternetConnectA(hInternet, serverIp.c_str(), port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (!hConnect) {
        InternetCloseHandle(hInternet);
        return "";
    }

    // 3. 创建一个 HTTP POST 请求，指向我们的激活 API
    const char* acceptTypes[] = { "application/json", NULL };
    HINTERNET hRequest = HttpOpenRequestA(hConnect, "POST", "/api/activate", NULL, NULL, acceptTypes, INTERNET_FLAG_RELOAD, 0);
    if (!hRequest) {
        InternetCloseHandle(hConnect);
        InternetCloseHandle(hInternet);
        return "";
    }
    // 4. 组装要发送的标准的 JSON 载荷
    nlohmann::json j;
    j["hardware_id"] = hardwareId;
    j["activate_key"] = activate_key;
    j["features"] = features; // 如果features本身是结构体/数组，也能自动解析

    std::string jsonPayload = j.dump();
    std::string headers = "Content-Type: application/json\r\n";

    // 5. 正式发送数据到服务器
    BOOL bSend = HttpSendRequestA(hRequest, headers.c_str(), static_cast<DWORD>(headers.length()),
        (LPVOID)jsonPayload.c_str(), static_cast<DWORD>(jsonPayload.length()));

    if (bSend) {
        // 6. 循环读取服务器发回来的结果（即包含 License 的 JSON）
        char buffer[1024];
        DWORD bytesRead = 0;
        while (InternetReadFile(hRequest, buffer, sizeof(buffer) - 1, &bytesRead) && bytesRead > 0) {
            buffer[bytesRead] = '\0';
            responseData += buffer;
        }
    }

    // 7. 优雅清理句柄
    InternetCloseHandle(hRequest);
    InternetCloseHandle(hConnect);
    InternetCloseHandle(hInternet);

    return responseData;
}

/**
 * @brief 将服务器返回的原始 JSON 许可证数据保存到本地文件
 * @param licenseData 服务器返回的原始字符串
 * @return bool 是否保存成功
 */
bool VertificationLib::SaveLicenseToLocal(const std::string& licenseData) {
    std::cout << "[*] 此时此刻程序工作的绝对路径是: "
        << std::filesystem::current_path() << std::endl;
    if (licenseData.empty()) {
        std::cerr << "[-] 错误：尝试保存空的许可证数据！" << std::endl;
        return false;
    }

    // 以覆盖写入模式打开文件
    std::ofstream outFile(LICENSE_FILE_PATH, std::ios::out | std::ios::trunc);
    if (!outFile.is_open()) {
        std::cerr << "[-] 错误：无法创建或打开本地许可证文件进行写入！" << std::endl;
        return false;
    }

    // 写入数据
    outFile << licenseData;
    outFile.close();

    std::cout << "[+] 成功：许可证已安全缓存至本地 -> " << LICENSE_FILE_PATH << std::endl;
    return true;
}

/**
 * @brief 从本地文件读取缓存的许可证数据
 * @return std::string 读取到的许可证字符串，失败则返回空字符串
 */
std::string VertificationLib::LoadLicenseFromLocal() {
    std::cout << "[*] 此时此刻程序工作的绝对路径是: "
        << std::filesystem::current_path() << std::endl;
    std::ifstream inFile(LICENSE_FILE_PATH, std::ios::in);
    if (!inFile.is_open()) {
        // 文件不存在很正常，说明是第一次运行或者被删了
        return "";
    }

    // 读取文件的全部内容
    std::string licenseData((std::istreambuf_iterator<char>(inFile)),
        std::istreambuf_iterator<char>());
    inFile.close();

    return licenseData;
}

// =================================================================
// 【核心引入】你在 Ubuntu 上用 openssl rsa -pubout 提取出来的公钥内容
// 这里需要去掉头尾的 -----BEGIN PUBLIC KEY----- 和换行符，拼成一整串
// =================================================================
const std::string RSA_PUBLIC_KEY_B64 = R"(-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwpexW1exzok0b18HHpPk
9t + 7lUmlwh8NjOwkP5lORlfIpiNJK0p0mghB1zV2kaHhnR11j5LsDMScG5H4NihF
z + wlf308SHDWH4epsMxv5qejntajzo6o1FEvvrRFiFTvuzHrwTBCtjh2N9qgxzpA
6W4zgrhymFKr + K6a7BJ9sgI5CNI + BE3agIWNjcFs6ren3OV5aBBt5AICV4n1fxZi
6hGdDYmKXl54fgsCjGsYhKm / aQnM1zvnc1cunWKFfrDYCdERHyedmbqXyNpYsTHl
fCh0sUKxqfRwzl5ZJ1XxUQT / 7Ck8mLadN + W474nlXiNYSxK4t5UxEPZCBC / fN5IY
NQIDAQAB
---- - END PUBLIC KEY---- - )"; //公钥

// 辅助工具：将标准的 RSA 公钥 Base64 转换为微软内部认的 BCRYPT_RSAKEY_BLOB 字节流
// =================================================================
std::vector<unsigned char> VertificationLib::ConvertPemPubKeyToBcryptBlob(std::string pubKeyB64) {
    // 1. 暴力清洗：只保留 Base64 核心字符
    std::string finalKey = "";
    for (char c : pubKeyB64) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
            finalKey += c;
        }
    }

    // 2. 剔除可能存在的头尾标签文本
    size_t endTrash = finalKey.find("ENDPUBLICKEY");
    if (endTrash != std::string::npos) finalKey = finalKey.substr(0, endTrash);
    size_t startTrash = finalKey.find("BEGINPUBLICKEY");
    if (startTrash != std::string::npos) finalKey = finalKey.substr(startTrash + 14);

    // 3. Base64 解码成二进制 DER 字节流
    DWORD binaryLen = 0;
    CryptStringToBinaryA(finalKey.c_str(), 0, CRYPT_STRING_BASE64, NULL, &binaryLen, NULL, NULL);
    std::vector<unsigned char> derBuffer(binaryLen);
    CryptStringToBinaryA(finalKey.c_str(), 0, CRYPT_STRING_BASE64, derBuffer.data(), &binaryLen, NULL, NULL);

    // -----------------------------------------------------------------
    // 核心改动：两步解包法，兼容标准 OpenSSL 公钥
    // -----------------------------------------------------------------

    // 【第一步】：先用 X509_PUBLIC_KEY_INFO 结构解码，把 X.509 的外壳剥掉
    // 使用 CRYPT_DECODE_ALLOC_FLAG 让系统为我们分配内存，注意参数顺序
    DWORD publicKeyInfoLen = 0;
    PCERT_PUBLIC_KEY_INFO pPublicKeyInfo = NULL;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
        derBuffer.data(), (DWORD)derBuffer.size(),
        CRYPT_DECODE_ALLOC_FLAG, NULL, (void**)&pPublicKeyInfo, &publicKeyInfoLen)) {
        std::cerr << "[-] 错误：第一步解包 X.509 外壳失败！" << std::endl;
        return std::vector<unsigned char>();
    }

    if (!pPublicKeyInfo) return std::vector<unsigned char>();

    // 【第二步】：从剥出来的纯公钥数据（pPublicKeyInfo->PublicKey）里，转换出微软认的 CNG BLOB
    DWORD blobLen = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, CNG_RSA_PUBLIC_KEY_BLOB,
        pPublicKeyInfo->PublicKey.pbData, pPublicKeyInfo->PublicKey.cbData,
        0, NULL, NULL, &blobLen)) {
        std::cerr << "[-] 错误：第二步转换 CNG_RSA_PUBLIC_KEY_BLOB 失败！" << std::endl;
        LocalFree(pPublicKeyInfo);
        return std::vector<unsigned char>();
    }

    std::vector<unsigned char> bcryptBlob(blobLen);
    CryptDecodeObjectEx(X509_ASN_ENCODING, CNG_RSA_PUBLIC_KEY_BLOB,
        pPublicKeyInfo->PublicKey.pbData, pPublicKeyInfo->PublicKey.cbData,
        0, NULL, bcryptBlob.data(), &blobLen);

    // 释放第一步自动分配的内存
    LocalFree(pPublicKeyInfo);

    return bcryptBlob;
}

// ==========================================
// 公钥真正用在这里：RSA + SHA256 签名验证
// ==========================================
bool VertificationLib::WinRsaVerify(const std::vector<unsigned char>& cipherText, const std::vector<unsigned char>& signature) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    bool isDataValid = false;

    // 1. 打开 RSA 签名算法引擎
    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_RSA_ALGORITHM, NULL, 0))) {
        // 2. 将我们的公钥 Base64 转换并导入到微软的加密句柄中
        std::vector<unsigned char> blob = ConvertPemPubKeyToBcryptBlob(RSA_PUBLIC_KEY_B64);

        std::cout << "[DEBUG] 转换出来的 BcryptBlob 长度: " << blob.size() << " 字节" << std::endl;
        NTSTATUS importStatus = BCryptImportKeyPair(hAlg, NULL, BCRYPT_RSAPUBLIC_BLOB, &hKey, blob.data(), (ULONG)blob.size(), 0);

        if (!BCRYPT_SUCCESS(BCryptImportKeyPair(hAlg, NULL, BCRYPT_RSAPUBLIC_BLOB, &hKey, blob.data(), (ULONG)blob.size(), 0))) {
            printf("[-] 致命错误：BCryptImportKeyPair 导入公钥失败！错误码: 0x%08X\n", importStatus);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        // 3. 客户端自己在本地对接收到的【AES密文】计算一次 SHA-256 哈希值
        BCRYPT_ALG_HANDLE hHashAlg = NULL;
        BCRYPT_HASH_HANDLE hHash = NULL;
        std::vector<unsigned char> hash(32); // SHA-256 固定 32 字节

        BCryptOpenAlgorithmProvider(&hHashAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
        BCryptCreateHash(hHashAlg, &hHash, NULL, 0, NULL, 0, 0);
        BCryptHashData(hHash, (PUCHAR)cipherText.data(), (ULONG)cipherText.size(), 0);
        BCryptFinishHash(hHash, hash.data(), (ULONG)hash.size(), 0);

        BCryptDestroyHash(hHash);
        BCryptCloseAlgorithmProvider(hHashAlg, 0);

        // 4. 【核心绝杀】用公钥（hKey）对比【本地算的哈希（hash）】与【网络发来的签名（signature）】
        BCRYPT_PKCS1_PADDING_INFO paddingInfo;
        paddingInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM; // 指定签名的填充格式为 SHA-256


        // ---------------- Debug 代码 ----------------
        std::cout << "\n================ [DEBUG] ================" << std::endl;
        std::cout << "[*] 1. 客户端拆分出的密文(cipherText)长度: " << cipherText.size() << " 字节" << std::endl;
        std::cout << "[*] 2. 客户端计算出的 SHA-256 哈希值 (前 8 字节): ";
        for (int i = 0; i < 8 && i < hash.size(); i++) printf("%02X ", hash[i]);
        std::cout << "\n[*] 3. 客户端接收到的签名(signature)长度: " << signature.size() << " 字节" << std::endl;
        std::cout << "[*] 4. 客户端接收到的签名 (前 8 字节): ";
        for (int i = 0; i < 8 && i < signature.size(); i++) printf("%02X ", signature[i]);
        std::cout << "\n================================================\n" << std::endl;
        // --------------------------------------------------------
        NTSTATUS status = BCryptVerifySignature(hKey, &paddingInfo, hash.data(), (ULONG)hash.size(),
            (PUCHAR)signature.data(), (ULONG)signature.size(), BCRYPT_PAD_PKCS1);

        // 如果状态码是 0 (STATUS_SUCCESS)，说明签名完全合法，数据是服务器亲发的！
        if (status == 0) {
            isDataValid = true;
        }
    }

    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return isDataValid;
}

// ==========================================
// 1. 辅助工具：纯 C++ 简易字符串切分
// ==========================================
void VertificationLib::SplitLicense(const std::string& fullLicense, std::string& b64Cipher, std::string& b64Signature) {
    size_t dotPos = fullLicense.find('.');
    if (dotPos != std::string::npos) {
        b64Cipher = fullLicense.substr(0, dotPos);
        b64Signature = fullLicense.substr(dotPos + 1);
    }
}

// ==========================================
// 2. 辅助工具：Windows 原生 Base64 解码
// ==========================================
std::vector<unsigned char> VertificationLib::Base64Decode(const std::string& b64String) {
    DWORD binaryLen = 0;
    // 第一次调用获取解码后的实际缓冲区长度
    CryptStringToBinaryA(b64String.c_str(), 0, CRYPT_STRING_BASE64, NULL, &binaryLen, NULL, NULL);
    std::vector<unsigned char> buffer(binaryLen);
    // 第二次调用真正解码
    CryptStringToBinaryA(b64String.c_str(), 0, CRYPT_STRING_BASE64, buffer.data(), &binaryLen, NULL, NULL);
    return buffer;
}

// ==========================================
// 3. 核心解密：Windows 原生 AES-256-CBC 解密
// ==========================================
std::string VertificationLib::WinAesDecrypt(const std::vector<unsigned char>& cipherText) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    std::string plainText = "";

    // 打开 AES 算法提供者
    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0))) {
        // 设置为 CBC 模式
        BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);

        // 导入我们硬编码的 AES_KEY
        BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)AES_KEY.data(), (ULONG)AES_KEY.size(), 0);

        // 复制一份 IV（因为加密/解密过程中 IV 会被微软底层修改）
        std::vector<unsigned char> ivCopy = AES_IV;

        ULONG plainLen = 0;
        // 第一次调用获取明文所需长度
        BCryptDecrypt(hKey, (PUCHAR)cipherText.data(), (ULONG)cipherText.size(), NULL, ivCopy.data(), (ULONG)ivCopy.size(), NULL, 0, &plainLen, BCRYPT_BLOCK_PADDING);

        std::vector<unsigned char> plainBuffer(plainLen);
        // 第二次调用真正执行解密
        if (BCRYPT_SUCCESS(BCryptDecrypt(hKey, (PUCHAR)cipherText.data(), (ULONG)cipherText.size(), NULL, ivCopy.data(), (ULONG)ivCopy.size(), plainBuffer.data(), plainLen, &plainLen, BCRYPT_BLOCK_PADDING))) {
            plainText = std::string((char*)plainBuffer.data(), plainLen);
        }
    }

    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return plainText;
}

// ==========================================
// 4. 终极验证：比对解密出的数据与本地指纹
// ==========================================
bool VertificationLib::VerifyAndLicense(const std::string& catchResponse, const std::string& localHardwareId) {
    // 从你发来的 JSON 中提取出 "license" 字段（这里可以用简单字符串查找或真正的 JSON 库）
    std::cout << "\n[JSON DEBUG] 本地/服务器license原始数据长度: " << catchResponse.size() << " 字节" << std::endl;
    std::cout << "[JSON DEBUG] 原始数据内容: \n" << catchResponse << "\n----------------------\n" << std::endl;
    // 已经拿到完整的 license 字符串，例：b64_cipher.b64_signature
    std::string fullLicense = "";
    size_t start = catchResponse.find("\"license\":\"");
    if (start != std::string::npos) {
        start += 11;
        size_t end = catchResponse.find("\"", start);
        fullLicense = catchResponse.substr(start, end - start);
    }

    if (fullLicense.empty()) {
        std::cerr << "[-] 错误：服务器响应中没有合法的 License 数据！" << std::endl;
        return false;
    }

    // 1. 拆分密文与签名
    std::string b64Cipher, b64Signature;
    SplitLicense(fullLicense, b64Cipher, b64Signature);

    // 2. Base64 解码得到原始二进制数据
    std::vector<unsigned char> cipherText = Base64Decode(b64Cipher);
    std::vector<unsigned char> signature = Base64Decode(b64Signature);

    // 3. 使用硬编码公钥验证 RSA 数字签名
    std::cout << "[*] 正在使用硬编码公钥验证 RSA 数字签名..." << std::endl;
    if (!WinRsaVerify(cipherText, signature)) {
        std::cerr << "[-] 警报：RSA 签名验证失败！该许可证由非法第三方伪造，或者数据已被篡改！" << std::endl;
        return false; // 直接拒绝解密，把黑客拒之门外
    }
    std::cout << "[+] 公钥验证成功！该证书确由官方服务器颁发，未被篡改。" << std::endl;

    // 4. 进行AES 解密读取
    std::string decryptedData = WinAesDecrypt(cipherText);
    if (decryptedData.empty()) {
        std::cerr << "[-] 警告：AES 解密失败！密文可能被篡改或 AES 密钥不匹配。" << std::endl;
        return false;
    }

    std::cout << "[+] 成功解密出授权明文: " << decryptedData << std::endl;

    // 5. 解析明文数据（格式：硬件指纹,截止日期,开启模块）
    std::stringstream ss(decryptedData);
    std::string s_hardware_id, s_expire_date, s_features;
    std::getline(ss, s_hardware_id, ',');
    std::getline(ss, s_expire_date, ',');
    std::getline(ss, s_features, ',');

    // 6. 【生死核对】对比服务器下发的机器码和当前这台电脑的真机器码
    if (s_hardware_id != localHardwareId) {
        std::cerr << "[-] 拦截：该许可证绑定的硬件指纹为 [" << s_hardware_id
            << "], 但当前机器指纹为 [" << localHardwareId << "]！拒绝运行！" << std::endl;
        return false;
    }

    // 6. TODO: 核对当前系统时间是否超过 s_expire_date

    std::cout << "[+++] 完美通过验证！授权成功！" << std::endl;
    std::cout << "[*] 已开启模块: " << s_features << std::endl;
    return true;
}

int VertificationLib::VerificationUI(std::string serverIp, std::string features, int port) {
    std::cout << "=== 软件启动 ===" << std::endl;
    std::string activate_key;
    // 1. 获取本机的硬件指纹
    std::string localHardwareId = GetCombinedFingerprint();

    // 2. 尝试从本地【离线读取】证书
    std::cout << "[*] 正在检查本地是否存在许可证缓存..." << std::endl;
    std::string cachedResponse = LoadLicenseFromLocal();

    bool isAuthorized = false;

    if (!cachedResponse.empty()) {
        std::cout << "[+] 发现本地证书，正在进行本地审计..." << std::endl;
        // 调用我们之前写好的核心验证函数
        isAuthorized = VerifyAndLicense(cachedResponse, localHardwareId);
    }

    // 3. 如果本地没有证书，或者本地证书过期/验签失败了，再走【网络激活】
    if (!isAuthorized) {
        std::cout << "[-] 本地无有效证书，正在尝试连接服务器进行在线激活..." << std::endl;
        std::cout << "请输入激活码: ";
        std::cin >> activate_key;
        // 请求服务器（WinINet 网络请求代码，来自VertificationLib）
        std::string serverResponse = SendHardwareIdToServer(activate_key, features, serverIp, port);

        // 验证服务器返回的新证书
        isAuthorized = VerifyAndLicense(serverResponse, localHardwareId);

        if (isAuthorized) {
            // 核心：在线激活成功后，立刻持久化保存到本地，下次就能离线启动了！
            SaveLicenseToLocal(serverResponse);
        }
    }

    // 4. 最终权限判定
    if (isAuthorized) {
        std::cout << "\n软件授权成功！欢迎使用正版软件！\n" << std::endl;
        return 0;
    }
    else {
        std::cerr << "\n授权失败：请联系管理员获取正版授权！\n" << std::endl;
        system("pause");
        return -1;
    }
    return 0;
}