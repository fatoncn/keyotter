import Darwin
import Foundation

/// Where the two halves of the bundle find each other:
/// `NanoKey.app/Contents/MacOS/NanoKey` and `NanoKey.app/Contents/Helpers/nanokey`.
public enum InstallLayout {
    public static func cliPath() throws -> String {
        try partner(bundled: "Helpers/nanokey", debug: "nanokey")
    }

    public static func agentPath() throws -> String {
        try partner(bundled: "MacOS/NanoKey", debug: "NanoKeyApp")
    }

    /// The program that is running, wherever the link that started it is.
    public static func ownPath() throws -> String {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(getpid(), &buffer, UInt32(buffer.count)) > 0 else { throw NanoKeyError.posix("定位自身路径") }
        return String(cString: buffer)
    }

    private static func partner(bundled: String, debug: String) throws -> String {
        let directory = (try ownPath() as NSString).deletingLastPathComponent
        let path = (directory as NSString).deletingLastPathComponent + "/" + bundled
        if access(path, X_OK) == 0 { return path }
        #if DEBUG
        return directory + "/" + debug
        #else
        throw NanoKeyError("请使用 NanoKey.app 内自带的 nanokey（可以软链接，不要单独复制）")
        #endif
    }
}
