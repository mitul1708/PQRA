
def strip_comments(source, language):
    language = language.lower()

    line_comments = []
    block_comments = []

    if language in {
        "python", "ruby", "perl", "powershell",
        "shell", "yaml"
    }:
        line_comments.append("#")

    if language in {
        "java", "javascript", "typescript", "c",
        "cpp", "csharp", "go", "rust", "php",
        "kotlin", "swift", "scala", "dart",
        "objective-c", "objective-cpp"
    }:
        line_comments.append("//")
        block_comments.append(("/*", "*/"))

    if language == "php":
        line_comments.append("#")

    if language in {"lua"}:
        line_comments.append("--")
        block_comments.append(("--[[", "]]"))

    if language == "powershell":
        block_comments.append(("<#", "#>"))

    result = []
    i = 0
    quote = None
    escaped = False
    block_end = None

    while i < len(source):
        char = source[i]

        if block_end:
            if source.startswith(block_end, i):
                result.extend(" " * len(block_end))
                i += len(block_end)
                block_end = None
                continue

            result.append("\n" if char == "\n" else " ")
            i += 1
            continue

        if quote:
            result.append(char)

            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None

            i += 1
            continue

        if char in ("'", '"', "`"):
            quote = char
            result.append(char)
            i += 1
            continue

        block_start = next(
            (start for start, end in block_comments
             if source.startswith(start, i)),
            None
        )

        if block_start:
            block_end = next(
                end for start, end in block_comments
                if start == block_start
            )
            result.extend(" " * len(block_start))
            i += len(block_start)
            continue

        line_start = next(
            (marker for marker in line_comments
             if source.startswith(marker, i)),
            None
        )

        if line_start:
            while i < len(source) and source[i] != "\n":
                result.append(" ")
                i += 1
            continue

        result.append(char)
        i += 1

    return "".join(result)
