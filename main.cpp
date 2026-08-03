#include "pch.h"
#include <iostream>
#include "VertificationLib.h"

int main() {
    std::cout << "=== 客户端在线激活测试 ===" << std::endl;

    // 假设这是你用 Windows 静态库提取出来的硬件指纹
    std::string my_hardware_id = VertificationLib::GetCombinedFingerprint();

    // 你的 Ubuntu 服务器公网 IP
    std::string server_ip = "192.168.101.21";

    VertificationLib::VerificationUI(server_ip, "test", 80);

    std::cout << "[*] 正在向服务器发送硬件指纹: " << my_hardware_id << "..." << std::endl;
    std::string serverResponse = VertificationLib::SendHardwareIdToServer("AAAAAFoo57ot5w", "test", server_ip, 80);

    if (!serverResponse.empty()) {
        std::cout << "[+] 收到服务器响应:\n" << serverResponse << std::endl;
        // 下一步：客户端解析这个 JSON，拿到里面的 "license" 字段，进行解密和 RSA 校验！
    }
    else {
        std::cerr << "[-] 网络连接失败，请检查服务器是否开机或端口是否开放！" << std::endl;
    }

    return 0;
}