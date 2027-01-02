"""核对导出并重签名后的主应用、通知扩展和共享钥匙串权限。"""
import argparse
import plistlib
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("environment", choices=("sandbox", "production"))
    parser.add_argument("app", type=Path, help="导出 IPA 中的 Payload/DshMobile.app 或已签名的真机 .app")
    args = parser.parse_args()
    info = plistlib.loads((args.app / "Info.plist").read_bytes())
    subprocess.run(["codesign", "--verify", "--strict", str(args.app)], check=True)
    signed = plistlib.loads(subprocess.check_output(
        ["codesign", "-d", "--entitlements", "-", "--xml", str(args.app)]
    ))
    production = args.environment == "production"
    expected = "production" if production else "development"
    for name in ("aps-environment", "com.apple.developer.devicecheck.appattest-environment"):
        if signed.get(name) != expected:
            parser.error(f"{name} 缺失或不匹配，预期 {expected}")
    bundle = info["CFBundleIdentifier"]
    if (bundle == "com.lichaofan.dshmobile") != production:
        parser.error("Bundle ID 与目标推送环境不匹配")
    if not signed.get("application-identifier", "").endswith("." + bundle):
        parser.error("签名中的应用标识与 Bundle ID 不匹配")
    if production and signed.get("get-task-allow"):
        parser.error("正式包仍允许调试")
    extension = args.app / "PlugIns/NotificationService.appex"
    if not extension.is_dir():
        parser.error("缺少加密通知扩展 NotificationService")
    subprocess.run(["codesign", "--verify", "--strict", str(extension)], check=True)
    ext_info = plistlib.loads((extension / "Info.plist").read_bytes())
    ext_signed = plistlib.loads(subprocess.check_output(
        ["codesign", "-d", "--entitlements", "-", "--xml", str(extension)]
    ))
    group = signed["application-identifier"] + ".NotificationService"
    if (ext_info.get("CFBundleIdentifier") != bundle + ".NotificationService"
            or ext_signed.get("application-identifier") != group
            or ext_info.get("NSExtension", {}).get("NSExtensionPointIdentifier") != "com.apple.usernotifications.service"
            or (production and ext_signed.get("get-task-allow"))):
        parser.error("加密通知扩展标识或签名不匹配")
    if not signed.get("com.apple.developer.usernotifications.communication"):
        parser.error("主应用缺少通信通知权限")
    avatar_group = info.get("ShareAppGroup")
    for plist, entitlements in ((info, signed), (ext_info, ext_signed)):
        if (not avatar_group or plist.get("ShareAppGroup") != avatar_group
                or avatar_group not in entitlements.get("com.apple.security.application-groups", [])):
            parser.error("主应用和通知扩展未共享头像缓存目录")
        if (plist.get("PushPreviewAccessGroup") != group
                or group not in entitlements.get("keychain-access-groups", [])):
            parser.error("主应用和通知扩展缺少匹配的共享钥匙串权限")
    print(f"{bundle} 的 APNs、App Attest 和通知扩展签名符合 {args.environment} 配置")


if __name__ == "__main__":
    main()
