"""Rename generated protobuf classes whose names clash with C# members.

protoc's C# generator emits a class per message and a Clone() method on
each. A message named Clone therefore fails with CS0542. The class becomes
Clone_ (protoc's own suffix for clashes); descriptors and wire names keep the
proto name, so encoding and type URLs are unchanged.
"""
import re
import sys

CLASHES = ["Clone"]

for path in sys.argv[1:]:
    s = open(path).read()
    orig = s
    for name in CLASHES:
        if not re.search(rf"partial class {name}\b", s):
            continue
        new = name + "_"
        # Qualified type references.
        s = re.sub(rf"\.Proto\.{name}\b", f".Proto.{new}", s)
        # Declarations, constructors, generic arguments, and `new` expressions.
        s = re.sub(rf"partial class {name}\b", f"partial class {new}", s)
        s = re.sub(rf"\bpublic {name}\(", f"public {new}(", s)
        s = re.sub(rf"\bnew {name}\(", f"new {new}(", s)
        s = re.sub(rf"<{name}>", f"<{new}>", s)
        s = re.sub(rf"\bas {name}\)", f"as {new})", s)
        s = re.sub(rf"\(\s*{name} other\)", f"({new} other)", s)
        s = re.sub(rf"\bpublic {name} Clone\(\)", f"public {new} Clone()", s)
        s = re.sub(rf"\bpublic bool Equals\({name} other\)", f"public bool Equals({new} other)", s)
        s = re.sub(rf"\bpublic void MergeFrom\({name} other\)", f"public void MergeFrom({new} other)", s)
    if s != orig:
        open(path, "w").write(s)
