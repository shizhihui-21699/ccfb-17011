"""Approximate operand-stack effects for common PostScript operators.

The gateway does not need a complete PostScript interpreter.  These effects
only prevent ordinary CAD/font operators from leaving stale constants on the
symbolic stack where a later cvx/exec could mistake them for operands.
"""

from __future__ import annotations

from typing import Dict, Optional, Tuple

# name -> (operands consumed, results pushed as unknown values)
EFFECTS: Dict[bytes, Tuple[int, int]] = {}


def _add(names: str, pop: int, push: int = 0) -> None:
    for name in names.split():
        EFFECTS[name.encode()] = (pop, push)


# Arithmetic / type-ish operators.
_add("abs neg ceiling floor round truncate sqrt sin cos ln log not", 1, 1)
_add("add sub mul div idiv mod atan exp and or xor eq ne lt le gt ge", 2, 1)
_add("max min", 2, 1)

# Common path construction and graphics state operators.
_add("moveto rmoveto lineto rlineto", 2)
_add("curveto rcurveto", 6)
_add("arc arcn arcnt arct arcto", 5)
_add("setlinewidth setlinecap setlinejoin setmiterlimit setflat setgray "
     "setblackgeneration setundercolorremoval setsmoothness setoverprint "
     "setstrokeadjust setcolorrendering setflatness", 1)
_add("setrgbcolor sethsbcolor", 3)
_add("setcmykcolor", 4)
_add("sethalftone settransfer setcolortransfer setbg setblackgeneration", 1)
_add("translate", 2)
_add("rotate", 1)
_add("scale", 2)
_add("concat", 6)
_add("setmatrix", 6)
_add("setdash", 2)
_add("setcolorspace setcolor setpattern setfont setcolorrendering", 1)
_add("selectfont", 2)
_add("scalefont makefont", 2, 1)
_add("findfont", 1, 1)
_add("definefont", 2, 1)
_add("undefinefont", 1)

# Text showing operators consume their string/array and numeric adjustments.
_add("show", 1)
_add("ashow", 3)          # ax ay string
_add("widthshow", 4)      # cx cy char string
_add("awidthshow", 6)     # cx cy char ax ay string
_add("xshow yshow", 2)    # string numarray/numvalues
_add("xyshow", 2)
_add("glyphshow", 1)
_add("charpath", 2)
_add("stringwidth", 1, 2)

# Image/color forms often have many operands; popping the common leading count
# is enough to keep the abstract stack recent.
_add("image imagemask colorimage", 5)

# Miscellaneous ordinary operators that consume top-of-stack values.
_add("print = == printobject", 1)
_add("length typeof", 1, 1)
_add("executeonly noaccess readonly", 1, 1)
_add("bind", 1, 1)
_add("flush flushfile closefile", 1)
_add("resetfile", 1)
_add("eexec", 1)  # source/file semantics; encrypted body is treated as data
_add("ASCII85Decode ASCIIHexDecode FlateDecode RunLengthDecode", 0, 1)


def effect(name: bytes) -> Optional[Tuple[int, int]]:
    return EFFECTS.get(name)
