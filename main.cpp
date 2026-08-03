#include "pch.h"
#include <iostream>
#include "VertificationLib.h"

int main() {
    std::cout << "=== 客户端在线激活测试 ===" << std::endl;

    // 假设这是你用 Windows 静态库提取出来的硬件指纹
    std::string my_hardware_id = VertificationLib::GetCombinedFingerprint();

    // 你的 Ubuntu 服务器公网 IP
    std::string server_ip = "192.168.101.21";
    int port = 80;
    std::string activate_key = "AAAAAFoo57ot5w"; // 这是你在服务器端生成的激活码
    const std::string RSA_PUBLIC_KEY_B64 = R"(-----BEGIN PUBLIC KEY-----
    MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwpexW1exzok0b18HHpPk
    9t + 7lUmlwh8NjOwkP5lORlfIpiNJK0p0mghB1zV2kaHhnR11j5LsDMScG5H4NihF
    z + wlf308SHDWH4epsMxv5qejntajzo6o1FEvvrRFiFTvuzHrwTBCtjh2N9qgxzpA
    6W4zgrhymFKr + K6a7BJ9sgI5CNI + BE3agIWNjcFs6ren3OV5aBBt5AICV4n1fxZi
    6hGdDYmKXl54fgsCjGsYhKm / aQnM1zvnc1cunWKFfrDYCdERHyedmbqXyNpYsTHl
    fCh0sUKxqfRwzl5ZJ1XxUQT / 7Ck8mLadN + W474nlXiNYSxK4t5UxEPZCBC / fN5IY
    NQIDAQAB
    ---- - END PUBLIC KEY---- - )"; //公钥


    VertificationLib::VerificationUI(server_ip, "test", port, RSA_PUBLIC_KEY_B64);

    std::cout << "[*] 正在向服务器发送硬件指纹: " << my_hardware_id << "..." << std::endl;
    std::string serverResponse = VertificationLib::SendHardwareIdToServer(activate_key, "test", server_ip, port);

    if (!serverResponse.empty()) {
        std::cout << "[+] 收到服务器响应:\n" << serverResponse << std::endl;
        // 下一步：客户端解析这个 JSON，拿到里面的 "license" 字段，进行解密和 RSA 校验！
    }
    else {
        std::cerr << "[-] 网络连接失败，请检查服务器是否开机或端口是否开放！" << std::endl;
    }

    return 0;
}