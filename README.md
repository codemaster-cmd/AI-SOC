|﻿|#| |A|I|-|P|o|w|e|r|e|d| |S|O|C|:| |P|h|a|s|e| |1| |M|L| |P|i|p|e|l|i|n|e| |&| |P|r|e|p|r|o|c|e|s|s|i|n|g| |E|n|g|i|n|e|
|
|F|i|n|a|l|-|Y|e|a|r| |C|o|m|p|u|t|e|r| |E|n|g|i|n|e|e|r|i|n|g| |P|r|o|j|e|c|t|:| | |
|*|*|"|A|I|-|P|o|w|e|r|e|d| |S|O|C|:| |I|n|t|e|l|l|i|g|e|n|t| |T|h|r|e|a|t| |D|e|t|e|c|t|i|o|n| |a|n|d| |I|n|c|i|d|e|n|t| |R|e|s|p|o|n|s|e| |P|l|a|t|f|o|r|m| |w|i|t|h| |A|I|-|D|r|i|v|e|n| |R|e|s|p|o|n|s|e| |S|i|m|u|l|a|t|i|o|n| |a|n|d| |B|u|s|i|n|e|s|s| |I|m|p|a|c|t| |A|n|a|l|y|s|i|s|"|*|*|
|
|T|h|i|s| |m|o|d|u|l|e| |i|m|p|l|e|m|e|n|t|s| |*|*|P|h|a|s|e| |1|*|*|:| |t|h|e| |M|a|c|h|i|n|e| |L|e|a|r|n|i|n|g| |d|e|v|e|l|o|p|m|e|n|t| |e|n|v|i|r|o|n|m|e|n|t|,| |d|a|t|a|s|e|t| |i|n|s|p|e|c|t|i|o|n|,| |a|n|d| |l|e|a|k|a|g|e|-|f|r|e|e| |d|a|t|a| |p|r|e|p|r|o|c|e|s|s|i|n|g| |p|i|p|e|l|i|n|e| |f|o|r| |n|e|t|w|o|r|k| |i|n|t|r|u|s|i|o|n| |d|e|t|e|c|t|i|o|n| |u|s|i|n|g| |*|*|C|I|C|-|I|D|S|2|0|1|7|*|*|.|
|
|-|-|-|
|
|#|#| |1|.| |P|r|o|j|e|c|t| |D|i|r|e|c|t|o|r|y| |S|t|r|u|c|t|u|r|e|
|
|`|`|`|
|A|I|-|S|O|C|/|
|├|─|─| |c|o|n|f|i|g|/|
|│| | | |├|─|─| |m|l|_|c|o|n|f|i|g|.|y|a|m|l| | | | | | | | | | | | | |#| |D|a|t|a|s|e|t| |p|a|t|h|s|,| |p|r|e|p|r|o|c|e|s|s|i|n|g| |s|e|t|t|i|n|g|s|,| |S|M|O|T|E| |p|a|r|a|m|e|t|e|r|s|
|│| | | |├|─|─| |c|o|n|f|i|g|.|y|a|m|l| | | | | | | | | | | | | | | | |#| |G|l|o|b|a|l| |a|p|p|l|i|c|a|t|i|o|n| |c|o|n|f|i|g|u|r|a|t|i|o|n|
|│| | | |└|─|─| |w|e|i|g|h|t|s|.|y|a|m|l| | | | | | | | | | | | | | | |#| |C|o|n|f|i|g|u|r|a|b|l|e| |s|c|o|r|i|n|g| |t|h|r|e|s|h|o|l|d|s|
|│|
|├|─|─| |d|a|t|a|/|
|│| | | |├|─|─| |r|a|w|/| | | | | | | | | | | | | | | | | | | | | | | |#| |P|l|a|c|e| |y|o|u|r| |C|I|C|-|I|D|S|2|0|1|7| |C|S|V| |f|i|l|e|s| |h|e|r|e|
|│| | | |├|─|─| |p|r|o|c|e|s|s|e|d|/| | | | | | | | | | | | | | | | | |#| |L|e|a|k|a|g|e|-|f|r|e|e| |t|r|a|i|n|/|t|e|s|t| |p|a|r|t|i|t|i|o|n|s| |&| |m|e|t|a|d|a|t|a|
|│| | | |│| | | |├|─|─| |t|r|a|i|n|_|d|a|t|a|.|n|p|z| | | | | | | | | |#| |P|r|o|c|e|s|s|e|d| |X|_|t|r|a|i|n|,| |y|_|t|r|a|i|n| |(|w|i|t|h| |S|M|O|T|E|)|
|│| | | |│| | | |├|─|─| |t|e|s|t|_|d|a|t|a|.|n|p|z| | | | | | | | | | |#| |P|r|o|c|e|s|s|e|d| |X|_|t|e|s|t|,| |y|_|t|e|s|t| |(|u|n|t|o|u|c|h|e|d| |d|i|s|t|r|i|b|u|t|i|o|n|)|
|│| | | |│| | | |└|─|─| |p|r|e|p|r|o|c|e|s|s|i|n|g|_|m|e|t|a|d|a|t|a|.|j|s|o|n|
|│| | | |└|─|─| |s|a|m|p|l|e|s|/| | | | | | | | | | | | | | | | | | | |#| |S|a|m|p|l|e| |J|S|O|N| |&| |C|S|V| |f|l|o|w|s| |f|o|r| |t|e|s|t|i|n|g|
|│|
|├|─|─| |m|o|d|e|l|s|/|
|│| | | |├|─|─| |e|n|c|o|d|e|r|s|/| | | | | | | | | | | | | | | | | | |#| |P|r|e|p|r|o|c|e|s|s|i|n|g| |a|r|t|i|f|a|c|t|s|
|│| | | |│| | | |├|─|─| |s|c|a|l|e|r|.|p|k|l| | | | | | | | | | | | | |#| |F|i|t|t|e|d| |S|t|a|n|d|a|r|d|S|c|a|l|e|r| |/| |R|o|b|u|s|t|S|c|a|l|e|r|
|│| | | |│| | | |├|─|─| |l|a|b|e|l|_|e|n|c|o|d|e|r|.|p|k|l| | | | | | |#| |A|t|t|a|c|k| |c|l|a|s|s| |e|n|c|o|d|e|r|
|│| | | |│| | | |├|─|─| |f|e|a|t|u|r|e|_|n|a|m|e|s|.|p|k|l| | | | | | |#| |O|r|d|e|r|e|d| |f|e|a|t|u|r|e| |n|a|m|e|s| |l|i|s|t|
|│| | | |│| | | |└|─|─| |i|m|p|u|t|a|t|i|o|n|_|v|a|l|u|e|s|.|p|k|l| | |#| |M|e|d|i|a|n| |i|m|p|u|t|a|t|i|o|n| |l|o|o|k|u|p|
|│| | | |└|─|─| |s|a|v|e|d|_|m|o|d|e|l|s|/| | | | | | | | | | | | | | |#| |S|e|r|i|a|l|i|z|e|d| |M|L| |m|o|d|e|l|s| |(|P|h|a|s|e| |2|)|
|│|
|├|─|─| |s|r|c|/|
|│| | | |├|─|─| |c|o|m|m|o|n|/|
|│| | | |│| | | |├|─|─| |l|o|g|g|e|r|.|p|y| | | | | | | | | | | | | | |#| |S|t|r|u|c|t|u|r|e|d| |l|o|g|g|i|n|g| |u|t|i|l|i|t|y|
|│| | | |│| | | |└|─|─| |s|c|h|e|m|a|s|.|p|y| | | | | | | | | | | | | |#| |P|y|d|a|n|t|i|c| |d|a|t|a| |s|c|h|e|m|a|s|
|│| | | |└|─|─| |m|l|/|
|│| | | | | | | |├|─|─| |d|a|t|a|s|e|t|_|l|o|a|d|e|r|.|p|y| | | | | | |#| |M|o|d|u|l|e| |1|:| |D|i|s|c|o|v|e|r|s|,| |i|n|s|p|e|c|t|s|,| |a|n|d| |l|o|a|d|s| |C|S|V|s|
|│| | | | | | | |├|─|─| |p|r|e|p|r|o|c|e|s|s|o|r|.|p|y| | | | | | | | |#| |M|o|d|u|l|e| |2|:| |C|l|e|a|n|s|,| |d|e|d|u|p|l|i|c|a|t|e|s|,| |i|m|p|u|t|e|s|,| |a|n|d| |e|n|c|o|d|e|s|
|│| | | | | | | |└|─|─| |p|i|p|e|l|i|n|e|.|p|y| | | | | | | | | | | | |#| |M|o|d|u|l|e| |3|:| |S|p|l|i|t|,| |s|c|a|l|e|,| |S|M|O|T|E|,| |a|n|d| |s|a|v|e| |p|a|r|t|i|t|i|o|n|s|
|│|
|├|─|─| |t|e|s|t|s|/|
|│| | | |└|─|─| |t|e|s|t|_|m|l|_|p|i|p|e|l|i|n|e|.|p|y| | | | | | | | |#| |A|u|t|o|m|a|t|e|d| |u|n|i|t| |t|e|s|t| |s|u|i|t|e|
|│|
|├|─|─| |r|e|q|u|i|r|e|m|e|n|t|s|.|t|x|t| | | | | | | | | | | | | | | |#| |M|i|n|i|m|a|l| |P|y|t|h|o|n| |d|e|p|e|n|d|e|n|c|i|e|s|
|├|─|─| |r|u|n|_|p|r|e|p|r|o|c|e|s|s|i|n|g|.|p|y| | | | | | | | | | | |#| |U|n|i|f|i|e|d| |C|L|I| |t|o|o|l| |(|i|n|s|p|e|c|t|,| |r|u|n|,| |v|e|r|i|f|y|)|
|└|─|─| |R|E|A|D|M|E|.|m|d| | | | | | | | | | | | | | | | | | | | | | |#| |D|o|c|u|m|e|n|t|a|t|i|o|n| |&| |v|i|v|a| |g|u|i|d|e|
|`|`|`|
|
|-|-|-|
|
|#|#| |2|.| |E|n|v|i|r|o|n|m|e|n|t| |S|e|t|u|p|
|
|#|#|#| |P|r|e|r|e|q|u|i|s|i|t|e|s|
|*| |P|y|t|h|o|n| |3|.|1|0| |o|r| |3|.|1|1| |i|n|s|t|a|l|l|e|d|.|
|*| |P|o|w|e|r|S|h|e|l|l| |o|r| |C|o|m|m|a|n|d| |P|r|o|m|p|t|.|
|
|#|#|#| |S|t|e|p| |1|:| |C|r|e|a|t|e| |a|n|d| |A|c|t|i|v|a|t|e| |V|i|r|t|u|a|l| |E|n|v|i|r|o|n|m|e|n|t|
|`|`|`|p|o|w|e|r|s|h|e|l|l|
|#| |C|r|e|a|t|e| |v|i|r|t|u|a|l| |e|n|v|i|r|o|n|m|e|n|t|
|p|y|t|h|o|n| |-|m| |v|e|n|v| |v|e|n|v|
|
|#| |A|c|t|i|v|a|t|e| |o|n| |W|i|n|d|o|w|s| |(|P|o|w|e|r|S|h|e|l|l|)|
|.|\|v|e|n|v|\|S|c|r|i|p|t|s|\|A|c|t|i|v|a|t|e|.|p|s|1|
|
|#| |A|c|t|i|v|a|t|e| |o|n| |W|i|n|d|o|w|s| |(|C|o|m|m|a|n|d| |P|r|o|m|p|t|)|
|.|\|v|e|n|v|\|S|c|r|i|p|t|s|\|a|c|t|i|v|a|t|e|.|b|a|t|
|`|`|`|
|
|#|#|#| |S|t|e|p| |2|:| |I|n|s|t|a|l|l| |D|e|p|e|n|d|e|n|c|i|e|s|
|`|`|`|p|o|w|e|r|s|h|e|l|l|
|p|i|p| |i|n|s|t|a|l|l| |-|r| |r|e|q|u|i|r|e|m|e|n|t|s|.|t|x|t|
|`|`|`|
|
|-|-|-|
|
|#|#| |3|.| |H|o|w| |t|o| |P|r|o|v|i|d|e| |t|h|e| |D|a|t|a|s|e|t|
|
|1|.| |D|o|w|n|l|o|a|d| |y|o|u|r| |C|I|C|-|I|D|S|2|0|1|7| |C|S|V| |f|i|l|e|(|s|)| |(|e|.|g|.|,| |`|F|r|i|d|a|y|-|W|o|r|k|i|n|g|H|o|u|r|s|-|A|f|t|e|r|n|o|o|n|-|D|D|o|s|.|p|c|a|p|_|I|S|C|X|.|c|s|v|`|,| |`|W|e|d|n|e|s|d|a|y|-|w|o|r|k|i|n|g|H|o|u|r|s|.|p|c|a|p|_|I|S|C|X|.|c|s|v|`|,| |e|t|c|.|)|.|
|2|.| |C|o|p|y| |o|r| |m|o|v|e| |t|h|e|m| |i|n|t|o| |t|h|e| |`|d|a|t|a|/|r|a|w|/|`| |f|o|l|d|e|r|:|
| | | |`|`|`|
| | | |A|I|-|S|O|C|/|d|a|t|a|/|r|a|w|/|y|o|u|r|_|d|a|t|a|s|e|t|_|f|i|l|e|.|c|s|v|
| | | |`|`|`|
| | | |*|(|M|u|l|t|i|p|l|e| |C|S|V| |f|i|l|e|s| |c|a|n| |b|e| |p|l|a|c|e|d| |t|o|g|e|t|h|e|r|;| |t|h|e| |l|o|a|d|e|r| |w|i|l|l| |a|u|t|o|m|a|t|i|c|a|l|l|y| |d|i|s|c|o|v|e|r| |a|n|d| |c|o|n|c|a|t|e|n|a|t|e| |t|h|e|m|)|.|*|
|
|-|-|-|
|
|#|#| |4|.| |H|o|w| |t|o| |R|u|n| |t|h|e| |P|r|e|p|r|o|c|e|s|s|i|n|g| |P|i|p|e|l|i|n|e|
|
|T|h|e| |p|i|p|e|l|i|n|e| |i|s| |m|a|n|a|g|e|d| |v|i|a| |`|r|u|n|_|p|r|e|p|r|o|c|e|s|s|i|n|g|.|p|y|`|:|
|
|#|#|#| |S|t|e|p| |1|:| |I|n|s|p|e|c|t| |t|h|e| |R|a|w| |D|a|t|a|s|e|t|
|I|n|s|p|e|c|t| |f|i|l|e| |s|i|z|e|s|,| |r|o|w| |c|o|u|n|t|s|,| |c|o|l|u|m|n|s|,| |a|n|d| |t|a|r|g|e|t| |l|a|b|e|l| |d|i|s|t|r|i|b|u|t|i|o|n|s| |w|i|t|h|o|u|t| |m|o|d|i|f|y|i|n|g| |a|n|y|t|h|i|n|g|:|
|`|`|`|p|o|w|e|r|s|h|e|l|l|
|p|y|t|h|o|n| |r|u|n|_|p|r|e|p|r|o|c|e|s|s|i|n|g|.|p|y| |-|-|i|n|s|p|e|c|t|
|`|`|`|
|
|#|#|#| |S|t|e|p| |2|:| |R|u|n| |t|h|e| |P|r|e|p|r|o|c|e|s|s|i|n|g| |P|i|p|e|l|i|n|e|
|E|x|e|c|u|t|e| |e|n|d|-|t|o|-|e|n|d| |c|l|e|a|n|i|n|g|,| |d|e|d|u|p|l|i|c|a|t|i|o|n|,| |f|e|a|t|u|r|e| |s|e|l|e|c|t|i|o|n|,| |s|t|r|a|t|i|f|i|e|d| |s|p|l|i|t|t|i|n|g|,| |s|c|a|l|i|n|g|,| |a|n|d| |S|M|O|T|E|:|
|`|`|`|p|o|w|e|r|s|h|e|l|l|
|p|y|t|h|o|n| |r|u|n|_|p|r|e|p|r|o|c|e|s|s|i|n|g|.|p|y| |-|-|r|u|n|
|`|`|`|
|
|#|#|#| |S|t|e|p| |3|:| |V|e|r|i|f|y| |t|h|e| |P|r|o|c|e|s|s|e|d| |P|a|r|t|i|t|i|o|n|s|
|V|e|r|i|f|y| |t|h|a|t| |t|r|a|i|n| |a|n|d| |t|e|s|t| |a|r|r|a|y|s| |a|r|e| |m|a|t|h|e|m|a|t|i|c|a|l|l|y| |v|a|l|i|d|,| |h|a|v|e| |z|e|r|o| |m|i|s|s|i|n|g|/|i|n|f|i|n|i|t|e| |v|a|l|u|e|s|,| |a|n|d| |t|h|a|t| |t|e|s|t| |d|a|t|a| |w|a|s| |u|n|t|o|u|c|h|e|d| |b|y| |S|M|O|T|E|:|
|`|`|`|p|o|w|e|r|s|h|e|l|l|
|p|y|t|h|o|n| |r|u|n|_|p|r|e|p|r|o|c|e|s|s|i|n|g|.|p|y| |-|-|v|e|r|i|f|y|
|`|`|`|
|
|-|-|-|
|
|#|#| |5|.| |R|u|n|n|i|n|g| |A|u|t|o|m|a|t|e|d| |U|n|i|t| |T|e|s|t|s|
|
|R|u|n| |t|h|e| |t|e|s|t| |s|u|i|t|e| |w|i|t|h| |p|y|t|e|s|t| |t|o| |e|n|s|u|r|e| |d|a|t|a| |h|y|g|i|e|n|e| |a|n|d| |l|e|a|k|a|g|e| |p|r|e|v|e|n|t|i|o|n|:|
|`|`|`|p|o|w|e|r|s|h|e|l|l|
|p|y|t|h|o|n| |-|m| |p|y|t|e|s|t| |t|e|s|t|s|/|t|e|s|t|_|m|l|_|p|i|p|e|l|i|n|e|.|p|y| |-|v|
|`|`|`|
|
|-|-|-|
|
|#|#| |6|.| |V|i|v|a| |D|e|f|e|n|s|e| |G|u|i|d|e|:| |K|e|y| |E|n|g|i|n|e|e|r|i|n|g| |D|e|c|i|s|i|o|n|s|
|
|B|e| |r|e|a|d|y| |t|o| |e|x|p|l|a|i|n| |t|h|e|s|e| |p|o|i|n|t|s| |t|o| |e|x|a|m|i|n|e|r|s|:|
|
|1|.| |*|*|W|h|y| |d|r|o|p| |s|o|c|k|e|t|/|i|d|e|n|t|i|t|y| |c|o|l|u|m|n|s| |(|`|S|o|u|r|c|e| |I|P|`|,| |`|T|i|m|e|s|t|a|m|p|`|,| |`|F|l|o|w| |I|D|`|)|?|*|*|
| | | |*| |*|E|x|a|m|i|n|e|r| |Q|u|e|s|t|i|o|n|*|:| |W|h|y| |d|i|d| |y|o|u| |r|e|m|o|v|e| |I|P| |a|d|d|r|e|s|s|e|s| |a|n|d| |t|i|m|e|s|t|a|m|p|s|?|
| | | |*| |*|A|n|s|w|e|r|*|:| |N|e|t|w|o|r|k| |s|o|c|k|e|t| |i|d|e|n|t|i|f|i|e|r|s| |l|e|a|d| |t|o| |*|*|d|a|t|a| |l|e|a|k|a|g|e|*|*| |a|n|d| |m|e|m|o|r|i|z|a|t|i|o|n|.| |A| |m|o|d|e|l| |t|r|a|i|n|e|d| |o|n| |s|p|e|c|i|f|i|c| |I|P| |a|d|d|r|e|s|s|e|s| |f|a|i|l|s| |w|h|e|n| |d|e|p|l|o|y|e|d| |o|n| |a| |n|e|w| |s|u|b|n|e|t|.| |B|y| |k|e|e|p|i|n|g| |o|n|l|y| |s|t|a|t|i|s|t|i|c|a|l| |f|l|o|w| |d|y|n|a|m|i|c|s| |(|p|a|c|k|e|t| |l|e|n|g|t|h|s|,| |i|n|t|e|r|-|a|r|r|i|v|a|l| |t|i|m|e|s|,| |T|C|P| |f|l|a|g| |c|o|u|n|t|s|)|,| |t|h|e| |m|o|d|e|l| |l|e|a|r|n|s| |*|*|a|d|v|e|r|s|a|r|y| |b|e|h|a|v|i|o|r|a|l| |p|a|t|t|e|r|n|s|*|*|.|
|
|2|.| |*|*|W|h|y| |f|i|t| |t|h|e| |S|c|a|l|e|r| |a|n|d| |I|m|p|u|t|e|r| |O|N|L|Y| |o|n| |T|r|a|i|n|i|n|g| |D|a|t|a|?|*|*|
| | | |*| |*|E|x|a|m|i|n|e|r| |Q|u|e|s|t|i|o|n|*|:| |H|o|w| |d|o| |y|o|u| |p|r|e|v|e|n|t| |d|a|t|a| |l|e|a|k|a|g|e| |d|u|r|i|n|g| |n|o|r|m|a|l|i|z|a|t|i|o|n|?|
| | | |*| |*|A|n|s|w|e|r|*|:| |C|a|l|c|u|l|a|t|i|n|g| |t|h|e| |m|e|a|n|/|m|e|d|i|a|n| |o|n| |t|h|e| |e|n|t|i|r|e| |d|a|t|a|s|e|t| |b|e|f|o|r|e| |s|p|l|i|t|t|i|n|g| |l|e|a|k|s| |t|e|s|t| |s|e|t| |d|i|s|t|r|i|b|u|t|i|o|n|s| |i|n|t|o| |t|h|e| |t|r|a|i|n|i|n|g| |p|r|o|c|e|s|s|.| |I|n| |o|u|r| |p|i|p|e|l|i|n|e|,| |`|f|i|t|_|t|r|a|n|s|f|o|r|m|(|)|`| |i|s| |c|a|l|l|e|d| |s|t|r|i|c|t|l|y| |o|n| |`|X|_|t|r|a|i|n|`|.| |T|h|e| |t|e|s|t| |s|e|t| |`|X|_|t|e|s|t|`| |i|s| |t|r|a|n|s|f|o|r|m|e|d| |u|s|i|n|g| |`|t|r|a|n|s|f|o|r|m|(|)|`| |w|i|t|h| |t|h|e| |t|r|a|i|n|i|n|g| |s|e|t| |s|t|a|t|i|s|t|i|c|s|.|
|
3. **Why apply SMOTE ONLY to Training Data?**
    * *Examiner Question*: Can we apply SMOTE to the entire dataset before splitting?
    * *Answer*: **Absolutely not.** Applying SMOTE before splitting introduces synthetic data points into the test set and leads to synthetic test samples derived from training neighbors. In our pipeline, SMOTE is applied strictly to `X_train` and `y_train`. The test set retains the real-world imbalanced distribution.

---

## 7. MongoDB Integration & Incident Management

### Configuration (`.env`)
Copy `.env.example` to `.env` and set your MongoDB URI:
```env
MONGODB_URI=mongodb://localhost:27017
MONGODB_DB_NAME=ai_soc_db
APP_ENV=development
```

### Supported MVP Collections
1. `incidents`: Persists detection alerts, network metadata, prediction probability, severity, approval status, and extension placeholders (`mitre_info`, `risk_score`, `business_impact`, `candidate_responses`, `recommended_response`, `decision_score`).
2. `assets`: Tracks corporate digital assets, criticalities (1-10), environments (Production, Staging), and services.
3. `analyst_feedback`: Records human analyst verification labels (`TRUE_POSITIVE`, `FALSE_POSITIVE`) for continuous retraining.
4. `audit_logs`: Immutable append-only audit trail logging all lifecycle actions (`INCIDENT_CREATED`, `STATUS_UPDATED`, etc.).

### Starting the FastAPI Server
```powershell
# Start the server with hot-reloading
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```
- Interactive Swagger UI: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- Alternative ReDoc: [http://127.0.0.1:8000/redoc](http://127.0.0.1:8000/redoc)

### Key API Endpoints
- `GET /api/v1/health` - Health status and model readiness.
- `POST /api/v1/threat/predict` - Direct ML inference on numerical flow features.
- `POST /api/v1/logs/analyze` - Ingests network telemetry, predicts threat class, evaluates severity, and auto-persists to MongoDB.
- `GET /api/v1/incidents` - Query and filter persisted incidents by status (`PENDING_REVIEW`, `APPROVED`, etc.) and severity (`HIGH`, `CRITICAL`).
- `GET /api/v1/incidents/{incident_id}` - Retrieve detailed incident telemetry.
- `PATCH /api/v1/incidents/{incident_id}/status` - Update approval status with analyst audit notes.

---

## 8. Running Automated Tests
Run the entire 43-test test suite covering ML pipelines, threat detection engine, FastAPI endpoints, and MongoDB service layer:
```powershell
python -m pytest tests/ -v
```

---

## 9. Running with Docker Compose

The entire AI-SOC stack (**React Frontend** $\rightarrow$ **FastAPI Backend** $\rightarrow$ **MongoDB**) is containerized using `docker-compose.yml`.

### Step 1: Configure Environment Variables
Ensure a `.env` file exists at the project root (copy `.env.example` if needed) and set a strong `JWT_SECRET_KEY`:
```powershell
Copy-Item .env.example .env
```

### Step 2: Build and Start the Stack
```powershell
docker compose up --build
```
To run in detached background mode:
```powershell
docker compose up --build -d
```

### Step 3: Access the Application
- **SOC Analyst Dashboard (React + Nginx)**: [http://localhost:3000](http://localhost:3000)
- **FastAPI Backend Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **Backend Health Check**: [http://localhost:8000/api/v1/health](http://localhost:8000/api/v1/health)
- **MongoDB**: `mongodb://localhost:27017` (internal service URI: `mongodb://mongodb:27017`)

> **Demo Login Accounts**:
> - Analyst (`ANALYST` role): username `soc_analyst` / password `password123`
> - SOC Lead (`ADMIN` role): username `soc_lead` / password `password123`

### Step 4: Stop the Stack
```powershell
docker compose down
```
*(Add `-v` to also remove the persistent `mongo_data` volume.)*
