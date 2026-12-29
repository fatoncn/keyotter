import Darwin
import Foundation

/// Where the two halves of the bundle find each other:
/// `KeyOtter.app/Contents/MacOS/KeyOtter` and `KeyOtter.app/Contents/Helpers/keyotter`.
public enum InstallLayout {
    public static func cliPath() throws -> String {
        try partner(bundled: "Helpers/keyotter", debug: "keyotter")
    }

    public static func agentPath() throws -> String {
        try partner(bundled: "MacOS/KeyOtter", debug: "KeyOtterApp")
    }

    /// The program that is running, wherever the link that started it is.
    public static func ownPath() throws -> String {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(getpid(), &buffer, UInt32(buffer.count)) > 0 else { throw KeyOtterError.posix("定位自身路径") }
        return String(cString: buffer)
    }

    private static func partner(bundled: String, debug: String) throws -> String {
        let directory = (try ownPath() as NSString).deletingLastPathComponent
        let path = (directory as NSString).deletingLastPathComponent + "/" + bundled
        if access(path, X_OK) == 0 { return path }
        #if DEBUG
        return directory + "/" + debug
        #else
        throw KeyOtterError("请使用 KeyOtter.app 内自带的 keyotter（可以软链接，不要单独复制）")
        #endif
    }
}
