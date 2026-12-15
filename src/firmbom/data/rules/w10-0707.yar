// firmbom YARA rules, 10x10 lane 0707: wave 7: camera, audio and media libraries
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0707_id3v2 {
  meta:
    name = "id3v2"
    id = "yara:fb_l0707_id3v2"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[\x00-\x1f\x7f][0-9]\.[0-9]\.[0-9]{1,2}\x00/
    $s1 = "Converting id3v1 tag to id3v2 in" ascii
    $s2 = "Adds/Modifies/Removes/Views id3v2 tags, modifies/converts/lists id3v1 tags" ascii
    $s3 = "No ID3v2 tag" ascii
  condition:
    $v and $s1 and ($s2 or $s3)
}
rule fb_l0707_mp3gain {
  meta:
    name = "mp3gain"
    id = "yara:fb_l0707_mp3gain"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[\x00-\x1f\x7f][0-9]\.[0-9]\.[0-9]{1,2}\x00/
    $s1 = "Undoing mp3gain changes (%d,%d) to %s..." ascii
    $s2 = "Well, in the past, mp3gain always simply wrapped the result up to 255." ascii
    $s3 = "MP3GAIN_UNDO" ascii
    $s4 = "MP3GAIN_MINMAX" ascii
  condition:
    $v and ($s1 or $s2) and ($s3 or $s4)
}

rule fb_l0707_mpgtx {
  meta:
    name = "mpgtx"
    id = "yara:fb_l0707_mpgtx"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[\x00-\x1f\x7f][0-9]\.[0-9]\.[0-9]{1,2}\x00/
    $s1 = "mpgtx: AT EOF - please stop me!" ascii
    $s2 = "updates, bugs, patch, money :    http://mpgtx.sourceforge.net" ascii
    $s3 = "Incompatible mpeg audio versions %s is mpeg %d %s is mpeg %d" ascii
  condition:
    $v and $s1 and ($s2 or $s3)
}

rule fb_l0707_murmur {
  meta:
    name = "murmur"
    id = "yara:fb_l0707_murmur"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]\.[0-9]\.[0-9]{1,3}\x00/
    $s1 = "Mumble server version " ascii
    $s2 = "ServerDB: invalid DB driver specified: '%s'. Murmur only supports QSQLITE, QMYSQL, and QPSQL." ascii
    $s3 = "Caught SIGHUP, will reopen %s" ascii
    $s4 = "Generated from murmur" ascii
  condition:
    $v and $s1 and ($s2 or $s3) and $s4
}

rule fb_l0707_normalize_audio {
  meta:
    name = "normalize"
    id = "yara:fb_l0707_normalize_audio"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]\.[0-9]\.[0-9]{1,2}\x00/
    $s1 = "Normalize volume of multiple WAV or MP3 audio files" ascii
    $s2 = "Files are already normalized, not adjusting..." ascii
    $s3 = "This copy of normalize is compiled with the following libraries:" ascii
    $s4 = "%s already normalized, not adjusting..." ascii
  condition:
    $v and $s1 and ($s2 or $s4) and $s3
}

rule fb_l0707_soundtouch {
  meta:
    name = "soundtouch"
    id = "yara:fb_l0707_soundtouch"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?)"
  strings:
    $v  = /[0-9]\.[0-9]\.?[0-9]?\x00{1,3}SoundTouch Version: %s/
    $s1 = "SoundTouch Version: %s" ascii
    $s2 = "numChannels == dest.getChannels()" ascii
    $s3 = "soundtouch_getVersionString" ascii
  condition:
    $v and $s2 and ($s1 or $s3)
}

