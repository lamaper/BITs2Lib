"""Pure port of the parts of Node.js lib/path.js (tag v16.6.0) that node-tar's
CHECKPATH uses: normalizeString, win32.{isAbsolute,parse(root only),resolve},
posix.{isAbsolute,resolve}. Line numbers refer to that file.

process.cwd() and process.env are not read: callers pass `process_cwd` and
`drive_cwds` explicitly so every result is deterministic.
"""

FWD, BACK, DOT, COLON = "/", "\\", ".", ":"


def _is_sep(c: str) -> bool:  # isPathSeparator, l.52
    return c in (FWD, BACK)


def _is_posix_sep(c: str) -> bool:  # isPosixPathSeparator, l.56
    return c == FWD


def _is_device_root(c: str) -> bool:  # isWindowsDeviceRoot, l.60
    return ("A" <= c <= "Z") or ("a" <= c <= "z")


def normalize_string(path: str, allow_above_root: bool, separator: str, is_sep) -> str:
    """normalizeString, l.66-128."""
    res = ""
    last_segment_length = 0
    last_slash = -1
    dots = 0
    code = ""
    i = 0
    while i <= len(path):
        if i < len(path):
            code = path[i]
        elif is_sep(code):
            break
        else:
            code = FWD
        if is_sep(code):
            if last_slash == i - 1 or dots == 1:
                pass
            elif dots == 2:
                if (len(res) < 2 or last_segment_length != 2
                        or res[-1] != DOT or res[-2] != DOT):
                    if len(res) > 2:
                        idx = res.rfind(separator)
                        if idx == -1:
                            res = ""
                            last_segment_length = 0
                        else:
                            res = res[:idx]
                            last_segment_length = len(res) - 1 - res.rfind(separator)
                        last_slash = i
                        dots = 0
                        i += 1
                        continue
                    elif len(res) != 0:
                        res = ""
                        last_segment_length = 0
                        last_slash = i
                        dots = 0
                        i += 1
                        continue
                if allow_above_root:
                    res += f"{separator}.." if len(res) > 0 else ".."
                    last_segment_length = 2
            else:
                seg = path[last_slash + 1:i]
                res = f"{res}{separator}{seg}" if len(res) > 0 else seg
                last_segment_length = i - last_slash - 1
            last_slash = i
            dots = 0
        elif code == DOT and dots != -1:
            dots += 1
        else:
            dots = -1
        i += 1
    return res


def _at(s: str, i: int) -> str:
    """charCodeAt out of range is NaN in JS: never equal to anything."""
    return s[i] if 0 <= i < len(s) else ""


def win32_is_absolute(path: str) -> bool:  # l.402-415
    if len(path) == 0:
        return False
    c = path[0]
    return _is_sep(c) or (len(path) > 2 and _is_device_root(c)
                          and path[1] == COLON and _is_sep(path[2]))


def win32_parse_root(path: str) -> str:
    """The `root` field of win32.parse, l.912-994 (other fields not needed)."""
    n = len(path)
    if n == 0:
        return ""
    c = path[0]
    if n == 1:
        return path if _is_sep(c) else ""
    root_end = 0
    if _is_sep(c):
        root_end = 1
        if _is_sep(path[1]):
            j = 2
            last = j
            while j < n and not _is_sep(path[j]):
                j += 1
            if j < n and j != last:
                last = j
                while j < n and _is_sep(path[j]):
                    j += 1
                if j < n and j != last:
                    last = j
                    while j < n and not _is_sep(path[j]):
                        j += 1
                    if j == n:
                        root_end = j
                    elif j != last:
                        root_end = j + 1
    elif _is_device_root(c) and path[1] == COLON:
        if n <= 2:
            return path
        root_end = 2
        if _is_sep(path[2]):
            if n == 3:
                return path
            root_end = 3
    return path[:root_end] if root_end > 0 else ""


def win32_resolve(*args: str, process_cwd: str, drive_cwds: dict | None = None) -> str:
    """win32.resolve, l.158-298. `drive_cwds` stands in for process.env['=X:']."""
    drive_cwds = drive_cwds or {}
    resolved_device = ""
    resolved_tail = ""
    resolved_absolute = False
    i = len(args) - 1
    while i >= -1:
        if i >= 0:
            path = args[i]
            if len(path) == 0:
                i -= 1
                continue
        elif len(resolved_device) == 0:
            path = process_cwd
        else:
            path = drive_cwds.get(f"={resolved_device}") or process_cwd
            if (path is None or (path[:2].lower() != resolved_device.lower()
                                 and _at(path, 2) == BACK)):
                path = f"{resolved_device}\\"
        n = len(path)
        root_end = 0
        device = ""
        is_abs = False
        c = _at(path, 0)
        if n == 1:
            if _is_sep(c):
                root_end = 1
                is_abs = True
        elif _is_sep(c):
            is_abs = True
            if _is_sep(_at(path, 1)):
                j = 2
                last = j
                while j < n and not _is_sep(path[j]):
                    j += 1
                if j < n and j != last:
                    first_part = path[last:j]
                    last = j
                    while j < n and _is_sep(path[j]):
                        j += 1
                    if j < n and j != last:
                        last = j
                        while j < n and not _is_sep(path[j]):
                            j += 1
                        if j == n or j != last:
                            device = f"\\\\{first_part}\\{path[last:j]}"
                            root_end = j
            else:
                root_end = 1
        elif _is_device_root(c) and _at(path, 1) == COLON:
            device = path[:2]
            root_end = 2
            if n > 2 and _is_sep(path[2]):
                is_abs = True
                root_end = 3
        if len(device) > 0:
            if len(resolved_device) > 0:
                if device.lower() != resolved_device.lower():
                    i -= 1
                    continue
            else:
                resolved_device = device
        if resolved_absolute:
            if len(resolved_device) > 0:
                break
        else:
            resolved_tail = f"{path[root_end:]}\\{resolved_tail}"
            resolved_absolute = is_abs
            if is_abs and len(resolved_device) > 0:
                break
        i -= 1
    resolved_tail = normalize_string(resolved_tail, not resolved_absolute, "\\", _is_sep)
    if resolved_absolute:
        return f"{resolved_device}\\{resolved_tail}"
    return f"{resolved_device}{resolved_tail}" or "."


def posix_is_absolute(path: str) -> bool:  # l.1156-1160
    return len(path) > 0 and path[0] == FWD


def posix_resolve(*args: str, process_cwd: str) -> str:
    """posix.resolve, l.1091-1121."""
    resolved_path = ""
    resolved_absolute = False
    i = len(args) - 1
    while i >= -1 and not resolved_absolute:
        path = args[i] if i >= 0 else process_cwd
        i -= 1
        if len(path) == 0:
            continue
        resolved_path = f"{path}/{resolved_path}"
        resolved_absolute = path[0] == FWD
    resolved_path = normalize_string(resolved_path, not resolved_absolute, "/", _is_posix_sep)
    if resolved_absolute:
        return f"/{resolved_path}"
    return resolved_path if len(resolved_path) > 0 else "."
