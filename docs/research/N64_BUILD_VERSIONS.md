# Nintendo 64 build versions

A lookup table of 72 Nintendo 64 ROM images with SDK release candidates, compiler-family fingerprints and graphics microcode. Most rows started as unattended ROM surveys. Verified project records update the function counts and evidence for the titles listed below. The survey contains only titles, identifiers, hashes and build evidence.

The presentation is inspired by DecompPipeline's public build-version references for [Xbox 360](https://github.com/GeneralAtrox/DecompPipeline/blob/master/docs/XBOX360_BUILD_VERSIONS.md) and [GameCube](https://github.com/GeneralAtrox/DecompPipeline/blob/master/docs/GAMECUBE_BUILD_VERSIONS.md). The N64 evidence and conclusions below were produced independently from the surveyed ROMs using the methods documented here.

**Scope.** The 72 surveyed images are mostly USA retail releases and include the Sydney 2000 prototype. Most build-version evidence comes from matching the executable code and reading microcode identifiers.

**The numbers.** SDK release candidates in all 72 images, microcode identifiers in 68 with explicit versions in 67, 54 KMC-majority and 18 IDO-majority compiler fingerprints, and 3 packed program images.

The [CSV](N64_BUILD_VERSIONS.csv) and [JSON](N64_BUILD_VERSIONS.json) provide the corresponding records with full SHA-1 digests, raw microcode identifiers and the complete SDK candidate lists.

## Reading your own game's microcode (no tool needed)

Graphics and audio microcode stamp a version into the ROM as text. Search a big-endian (`.z64`) ROM for `RSP Gfx ucode` or `RSP SW Version` with a hex editor or `strings`:

```
RSP Gfx ucode F3DEX       fifo 2.08  Yoshitaka Yasumoto 1999 Nintendo.
RSP SW Version: 2.0H, 02-12-97
```

The first is an F3DEX-family microcode with its version. The second is the older Fast3D software version line, whose `2.0H` also names the SDK release it shipped with. A game often carries several. A game that compresses its data may hide them.

## How each column was obtained

| Column | Source | How far to trust it |
|---|---|---|
| Game, ID, Rev, Size, SHA-1 | ROM file and header | read directly |
| Microcode | version strings in the ROM | read directly; absent strings do not prove absence |
| SDK (libultra) | library functions located in the game by comparing its code with builds of each libultra release; the releases whose functions fit are listed | evidence from code. Releases whose code is identical for the functions found cannot be told apart, so `2.0D-I` is a real range. |
| SDK fns | number of library functions identified that way | a count; more functions means a firmer SDK answer |
| Compiler | share of the game's functions whose code shape fits each compiler family: `kmc` = GCC 2.7.2 as shipped by KMC, `ido` = SGI IDO | inferred. It is a family, not a version or flags, and code from other compilers (SN Systems GCC, GCC 2.8, C++) is counted under the nearest family. |
| Functions | functions found in the program image | automatic discovery for survey-only titles and audited project counts where available. Madden 64 and Sydney 2000 count the resident program. Superman 64 counts the project’s resident catalogue. |
| Middleware | names found as text in the ROM | weak: a string only |

`libgultra` is the GCC-built SDK and `libultra` the IDO-built one; the table shows the release (`_rom`) variant where found.

## Games

| Game | ID | Rev | Size | SDK (libultra) | SDK fns | Compiler | Functions | Microcode | Middleware | SHA-1 |
|---|---|---|---|---|---|---|---|---|---|---|
| 40 Winks (USA) (Piko Interactive) | N4WE | 0 | 32 MB | libgultra_rom 2.0J | 257 | kmc 95%, ido 5% | 1552 | F3DEX.NoN 2.08 fifo | - | `420f0ed3b67f` |
| AeroGauge (USA) | NAGE | 0 | 8 MB | libultra_rom 2.0D-I | 272 | ido 99% | 1212 | F3DEX 1.23, F3DEX.NoN 1.23 | - | `77626171c35f` |
| Armorines - Project S.W.A.R.M. (USA) (packed) | NARE | 0 | 16 MB | libgultra_rom 2.0D-J | 48 | kmc 94%, ido 6% | 4270 | F3DEX.NoN 2.05 fifo, L3DEX 2.05 fifo | - | `d9f55acf77a5` |
| Asteroids Hyper 64 (USA) | NAHE | 0 | 4 MB | libgultra_rom 2.0J | 243 | kmc 98% | 1312 | F3DEX 2.06 fifo, L3DEX 2.06 fifo | - | `329f4d560b0b` |
| Automobili Lamborghini (USA) | NLCE | 0 | 4 MB | libultra_rom 2.0D-I | 246 | ido 90%, kmc 10% | 624 | F3DEX 1.21 | - | `78b36b480404` |
| Bassmasters 2000 (USA) | NB4E | 0 | 12 MB | libgultra_rom 2.0J | 146 | kmc 94%, ido 6% | 830 | F3DEX 2.08 fifo | - | `946b3e08a1a4` |
| Batman Beyond - Return of the Joker (USA) | NJQE | 0 | 4 MB | libgultra_rom 2.0K-L | 254 | kmc 92%, ido 8% | 1574 | F3DEX 2.08 fifo | - | `f73823582509` |
| BattleTanx (USA) | NBXE | 0 | 8 MB | libultra_rom 2.0D-I | 243 | kmc 83%, ido 17% | 1738 | F3DEX 1.21 | - | `535860d94173` |
| BattleTanx - Global Assault (USA) | NBQE | 0 | 8 MB | libultra_rom 2.0D-H | 255 | kmc 88%, ido 12% | 1879 | F3DEX 2.07 fifo | - | `805248fb0a0e` |
| Beetle Adventure Racing! (USA) (En,Fr,De) | NNSE | 0 | 16 MB | libultra_rom 2.0D-I | 236 | ido 86%, kmc 14% | 471 | F3DEX.NoN 2.07 fifo, F3DEX.NoN 2.07 xbus, F3DEX.Rej 2.07 fifo, F3DEX.Rej 2.07 xbus | - | `e5ab4d226c08` |
| Big Mountain 2000 (USA) | NMUE | 0 | 12 MB | libultra_rom 2.0J | 222 | ido 98% | 713 | F3DEX.NoN 2.06 fifo, F3DLX.Rej 2.06 fifo, S2DEX 1.07 | - | `e28f3ebfb7bc` |
| Brunswick Circuit Pro Bowling (USA) | NOWE | 0 | 8 MB | libgultra 2.0J | 303 | kmc 94%, ido 6% | 1792 | F3DLX.NoN 1.23 | - | `91f6f7843a74` |
| Bug's Life, A (USA) | NBYE | 0 | 12 MB | libgultra_rom 2.0D-I | 205 | kmc 79%, ido 21% | 888 | F3DEX 1.23, F3DLX 1.23 | - | `697c1e895fc8` |
| Carmageddon 64 (USA) | NCDE | 0 | 16 MB | libgultra_rom 2.0D-I | 233 | kmc 95% | 1145 | F3DEX.NoN 2.05 fifo, S2DEX 1.06 | - | `dc7495093fb9` |
| Charlie Blast's Territory (USA) | NCBE | 0 | 4 MB | libgultra 2.0D-I | 280 | kmc 74%, ido 26% | 899 | F3DEX 1.23 | - | `30cd3d202ae7` |
| Chopper Attack (USA) | NCHE | 0 | 8 MB | libultra_rom 2.0D-I | 231 | ido 96% | 893 | SW 2.0H | - | `1e3f1c94c806` |
| Clay Fighter - Sculptor's Cut (USA) | NC2E | 0 | 16 MB | libgultra_rom 2.0D-I | 216 | kmc 94%, ido 6% | 1025 | F3DEX.NoN 1.21, F3DLP.Rej 1.21, F3DLX.NoN 1.21, F3DLX.Rej 1.21 | - | `28697fba130d` |
| Clay Fighter 63 1-3 (USA) | NCFE | 0 | 12 MB | libultra_rom 2.0D-I | 216 | ido 92%, kmc 8% | 981 | F3DEX.NoN 1.21, F3DLP.Rej 1.21, F3DLX.NoN 1.21, F3DLX.Rej 1.21 | - | `036873ab0d31` |
| Cruis'n Exotica (USA) | NXOE | 0 | 16 MB | libgultra_rom 2.0K-L | 265 | kmc 89%, ido 11% | 936 | F3DEX 2.08 fifo | - | `428f53a06010` |
| Cruis'n USA (USA) (Rev 2) | NCUE | 2 | 8 MB | libultra_rom 2.0D-H | 127 | ido 98% | 1155 | SW 2.0D | - | `54a875ee0b48` |
| CyberTiger (USA) | NT4E | 0 | 16 MB | libgultra_rom 2.0D-I | 231 | kmc 96% | 1412 | F3DEX 2.04 fifo, F3DEX.NoN 2.04 fifo, L3DEX 2.04 fifo, S2DEX 2.04 fifo | - | `14e0635ccc2a` |
| Destruction Derby 64 (USA) | NDEE | 0 | 16 MB | libgultra_rom 2.0J | 211 | kmc 95% | 1555 | F3DEX 2.07 fifo, S2DEX 2.07 fifo | - | `a2c0799e1356` |
| Duck Dodgers Starring Daffy Duck (USA) (En,Fr,Es) | NDUE | 0 | 16 MB | libultra_rom 2.0J-K | 130 | ido 87%, kmc 13% | 474 | F3DEX.NoN 2.08 fifo | - | `2c840e2991d6` |
| Earthworm Jim 3D (USA) | NJME | 0 | 16 MB | libgultra 2.0J | 280 | kmc 93%, ido 7% | 1342 | F3DEX 1.23 | - | `eab14f23640c` |
| Forsaken 64 (USA) | NFOE | 0 | 8 MB | libgultra_rom 2.0D-I | 268 | kmc 87%, ido 13% | 439 | F3DEX 1.23, L3DEX 1.23 | - | `7c670b224acf` |
| Hercules - The Legendary Journeys (USA) | NHCE | 0 | 16 MB | libgultra 2.0D-I | 289 | kmc 86%, ido 14% | 1511 | F3DEX 1.23, F3DEX 2.06 fifo, F3DEX.Rej 2.06 fifo, F3DLP.Rej 1.23, F3DLX.Rej 2.06 fifo | - | `5c3c4345be50` |
| Jeopardy! (USA) | NJOE | 0 | 4 MB | libultra_rom 2.0D-I | 226 | kmc 89%, ido 11% | 805 | SW 2.0H | - | `c5bcf3eff6bc` |
| John Romero's Daikatana (USA) | NDWE | 0 | 16 MB | libgultra_rom 2.0K-L | 257 | kmc 90%, ido 10% | 1123 | F3DEX 2.08 fifo | - | `08709013d512` |
| Killer Instinct Gold (USA) (Rev 2) | NKIE | 2 | 12 MB | libultra_rom 2.0D-I | 56 | ido 97% | 120 | none read | - | `aaeb492b1e53` |
| Knife Edge - Nose Gunner (USA) | NKEE | 0 | 8 MB | libultra_rom 2.0D-H | 190 | ido 93%, kmc 7% | 1160 | F3DEX 2.05 fifo, F3DLX.Rej 2.05 fifo | - | `b247167e37e7` |
| Knockout Kings 2000 (USA) | NKKE | 0 | 16 MB | libgultra_rom 2.0D-I | 208 | kmc 78%, ido 22% | 843 | F3DEX.NoN (version unspecified) | - | `ae7229676da9` |
| Madden Football 64 (USA) (packed) | N8ME | 0 | 12 MB | libultra_rom 2.0D-I | 135 | kmc 83%, ido 17% | 1383 | none read | - | `b0de34b759f1` |
| Midway's Greatest Arcade Hits - Volume 1 (USA) | NAIE | 0 | 4 MB | libgultra 2.0K-L | 40 | kmc 98% | 796 | SW 2.0H | - | `e24c61aaa5cf` |
| Milo's Astro Lanes (USA) | NBRE | 0 | 4 MB | libultra_rom 2.0D-H | 183 | kmc 78%, ido 22% | 1646 | F3DLX 1.21 | - | `7a0246e367ff` |
| Monopoly (USA) | NMOE | 0 | 8 MB | libgultra_rom 2.0J | 265 | kmc 99% | 1018 | F3DEX 2.08 fifo, F3DEX.NoN 2.08 fifo, F3DEX.Rej 2.08 fifo, F3DLX.Rej 2.08 fifo, L3DEX 2.08 fifo, S2DEX 2.08 fifo | - | `fd724bdc323a` |
| Nagano Winter Olympics '98 (USA) | NH5E | 0 | 12 MB | libultra_rom 2.0D-H | 220 | ido 98%, kmc 2% | 1470 | F3DEX 1.21 | - | `eaf543e19573` |
| Namco Museum 64 (USA) | NNME | 0 | 4 MB | libgultra_rom 2.0J | 127 | kmc 97% | 1770 | none read | - | `a934e08f8077` |
| New Tetris, The (USA) | NRIE | 0 | 12 MB | libultra_rom 2.0D-H | 210 | ido 93%, kmc 7% | 1591 | F3DEX.NoN 2.05 fifo | - | `83fff25e8218` |
| NFL Blitz (USA) | NBZE | 0 | 16 MB | libgultra_rom 2.0J | 205 | kmc 93%, ido 7% | 1699 | F3DEX 2.05 fifo, F3DLX.Rej 2.05 fifo | - | `2853afd9e38d` |
| NFL Blitz 2000 (USA) (Rev 1) | NBIE | 1 | 16 MB | libgultra_rom 2.0J | 257 | kmc 95% | 1376 | F3DEX 2.08 fifo, F3DLX.Rej 2.08 fifo | - | `3754c8fdf5cd` |
| Penny Racers (USA) | NCRE | 0 | 8 MB | libgultra_rom 2.0D-I | 248 | kmc 93%, ido 7% | 663 | F3DLX.NoN 1.23, L3DEX 1.23 | - | `1d4fce8ad6b1` |
| Pilotwings 64 (USA) | NPWE | 0 | 8 MB | libultra_rom 2.0D-I | 169 | ido 94%, kmc 6% | 1970 | SW 2.0D | - | `ec771aedf54e` |
| Power Rangers - Lightspeed Rescue (USA) | NPUE | 0 | 12 MB | libgultra_rom 2.0K-L | 152 | kmc 97% | 822 | F3DEX 2.08 xbus | - | `9c0b970dfa34` |
| Powerpuff Girls, The - Chemical X-Traction (USA) | NPQE | 0 | 8 MB | libgultra 2.0J | 259 | kmc 86%, ido 14% | 1195 | F3DEX 1.23 | - | `88e2032997cb` |
| Quake II (USA) | NQ2E | 0 | 12 MB | libgultra_rom 2.0D-I | 191 | kmc 98% | 1465 | F3DEX.NoN 1.23, F3DLP.Rej 1.23 | - | `2edb00e602e7` |
| Quest 64 (USA) | NETE | 0 | 16 MB | libultra_rom 2.0D-I | 257 | ido 98% | 847 | F3DEX 1.23 | - | `91b96e938c6d` |
| Razor Freestyle Scooter (USA) | NFQE | 0 | 8 MB | libgultra_rom 2.0K-L | 279 | kmc 96% | 1475 | F3DEX 2.08 fifo, F3DEX.NoN 2.08 fifo, F3DEX.Rej 2.08 fifo, F3DLX.Rej 2.08 fifo, L3DEX 2.08 fifo, S2DEX 2.08 fifo | - | `d107e8d28a26` |
| Ready 2 Rumble Boxing (USA) | NRDE | 0 | 32 MB | libgultra 2.0D-I | 304 | kmc 95% | 1801 | F3DLX 1.23, L3DEX 1.23 | - | `e60fedd535a7` |
| Ready 2 Rumble Boxing - Round 2 (USA) | N22E | 0 | 32 MB | libgultra 2.0D-I | 304 | kmc 95% | 2224 | F3DLX 1.23, L3DEX 1.23 | - | `42ad558c20dd` |
| Robotron 64 (USA) | NRXE | 0 | 8 MB | libultra_rom 2.0D-H | 186 | ido 98% | 1542 | F3DEX 1.21, F3DLP.Rej 1.21 | - | `285c720f6426` |
| Rugrats - Scavenger Hunt (USA) | NRGE | 0 | 16 MB | libgultra_rom 2.0D-I | 224 | kmc 83%, ido 17% | 1270 | F3DEX 1.23 | - | `fb2a62f16256` |
| Scooby-Doo! - Classic Creep Capers (USA) (Rev 1) | NSYE | 1 | 16 MB | libgultra_rom 2.0K-L | 248 | kmc 96% | 934 | F3DEX 2.08 fifo, L3DEX 2.08 fifo | - | `44dc4f2a148e` |
| Sesame Street - Elmo's Letter Adventure (USA) | NELE | 0 | 8 MB | libgultra 2.0D-I | 302 | kmc 96% | 964 | F3DEX 1.23 | Factor 5 | `97777ca06f4e` |
| Sesame Street - Elmo's Number Journey (USA) | NENE | 0 | 8 MB | libgultra 2.0D-I | 302 | kmc 96% | 973 | F3DEX 1.23 | Factor 5 | `7195ea96d9fe` |
| Snowboard Kids 2 (USA) | NK2E | 0 | 16 MB | libgultra_rom 2.0J | 191 | kmc 94%, ido 6% | 2789 | F3DEX 2.05 fifo, S2DEX 2.05 fifo | - | `5ce896fd6427` |
| South Park - Chef's Luv Shack (USA) (packed) | NCYE | 0 | 16 MB | libgultra_rom 2.0D-I | 125 | kmc 92%, ido 8% | 1204 | none read | - | `0344b569e841` |
| South Park Rally (USA) | NPRE | 0 | 16 MB | libgultra_rom 2.0K-L | 132 | kmc 95%, ido 5% | 1636 | F3DEX 2.08 xbus, L3DEX 2.08 xbus | - | `e0b9e2358b09` |
| Space Invaders (USA) | NIVE | 0 | 8 MB | libgultra_rom 2.0J | 216 | kmc 93%, ido 7% | 1592 | F3DEX 2.08 fifo, F3DLX.Rej 2.08 fifo, L3DEX 2.08 fifo | - | `6850205eace5` |
| Starshot - Space Circus Fever (USA) (En,Fr,Es) | NSCE | 0 | 12 MB | libgultra_rom 2.0J | 187 | kmc 91%, ido 9% | 1570 | F3DEX.NoN 2.03 fifo, F3DLX.Rej 2.03 fifo | - | `7def46651f55` |
| Superman - The New Superman Adventures (USA) | NSPE | 0 | 8 MB | libultra_rom 2.0D-I | 268 | ido 85%, kmc 15% | 1056 | F3DEX 1.23 | - | `c271db752610` |
| Sydney 2000 (USA prototype) |  | 0 | 32 MB | libgultra_rom 2.0J | 228 | kmc 92%, ido 8% | 743 | F3DEX 2.08 fifo | - | `711c79790a71` |
| Tarzan (USA) | NTAE | 0 | 16 MB | libgultra_rom 2.0K-L | 143 | kmc 94%, ido 6% | 1061 | F3DEX 2.08 fifo | - | `44c63a89e1e8` |
| Tetrisphere (USA) | NTPE | 0 | 8 MB | libultra_rom 2.0D-H | 170 | ido 94%, kmc 6% | 1050 | SW 2.0H | - | `32adaa274cee` |
| Tigger's Honey Hunt (USA) | NT9E | 0 | 16 MB | libgultra_rom 2.0K-L | 212 | kmc 83%, ido 17% | 2424 | F3DEX 2.08 fifo | - | `98db3a0f9025` |
| Tom and Jerry in Fists of Furry (USA) | NTJE | 0 | 12 MB | libgultra 2.0J | 280 | kmc 86%, ido 14% | 1185 | F3DEX 1.23 | - | `d8980a34ece4` |
| Tom Clancy's Rainbow Six (USA) | NR6E | 0 | 16 MB | libgultra_rom 2.0D-I | 245 | kmc 80%, ido 20% | 2007 | F3DEX 2.07 fifo, F3DEX.NoN 2.07 fifo, L3DEX 2.07 fifo | - | `f785674c670c` |
| Virtual Chess 64 (USA) (En,Fr,Es) | NVCE | 0 | 4 MB | libultra_rom 2.0D-I | 259 | ido 85%, kmc 15% | 970 | F3DEX 1.21 | - | `b3f84937813e` |
| Virtual Pool 64 (USA) | NVRE | 0 | 4 MB | libgultra_rom 2.0J | 199 | kmc 94%, ido 6% | 1871 | F3DEX 1.23, F3DLP.Rej 1.23, L3DEX 1.23 | - | `4fed63f7ee35` |
| WCW Nitro (USA) | NW3E | 0 | 12 MB | libgultra 2.0D-I | 283 | kmc 91%, ido 9% | 820 | F3DLX 1.23, SW 2.0H | Bink | `1f3b1a9e3485` |
| Wetrix (USA) (En,Fr,De,Es,It,Nl) | NWTE | 0 | 8 MB | libultra_rom 2.0D-H | 215 | kmc 77%, ido 23% | 901 | F3DEX.NoN 1.21 | - | `6e40312cf88a` |
| Wheel of Fortune (USA) | NWFE | 0 | 4 MB | libultra_rom 2.0D-I | 238 | kmc 91%, ido 9% | 775 | SW 2.0H | - | `b51b28660699` |
| Wipeout 64 (USA) | NWPE | 0 | 8 MB | libultra_rom 2.0D-I | 210 | kmc 85%, ido 15% | 983 | F3DLX 1.21, L3DEX 1.21, SW 2.0H | - | `54e4795aba4f` |

## Indexes

### By SDK release

- **libgultra 2.0D-I** (7): Charlie Blast's Territory (USA); Hercules - The Legendary Journeys (USA); Ready 2 Rumble Boxing (USA); Ready 2 Rumble Boxing - Round 2 (USA); Sesame Street - Elmo's Letter Adventure (USA); Sesame Street - Elmo's Number Journey (USA); WCW Nitro (USA)
- **libgultra 2.0J** (4): Brunswick Circuit Pro Bowling (USA); Earthworm Jim 3D (USA); Powerpuff Girls, The - Chemical X-Traction (USA); Tom and Jerry in Fists of Furry (USA)
- **libgultra 2.0K-L** (1): Midway's Greatest Arcade Hits - Volume 1 (USA)
- **libgultra_rom 2.0D-I** (11): Bug's Life, A (USA); Carmageddon 64 (USA); Clay Fighter - Sculptor's Cut (USA); CyberTiger (USA); Forsaken 64 (USA); Knockout Kings 2000 (USA); Penny Racers (USA); Quake II (USA); Rugrats - Scavenger Hunt (USA); South Park - Chef's Luv Shack (USA); Tom Clancy's Rainbow Six (USA)
- **libgultra_rom 2.0D-J** (1): Armorines - Project S.W.A.R.M. (USA)
- **libgultra_rom 2.0J** (13): 40 Winks (USA) (Piko Interactive); Asteroids Hyper 64 (USA); Bassmasters 2000 (USA); Destruction Derby 64 (USA); Monopoly (USA); Namco Museum 64 (USA); NFL Blitz (USA); NFL Blitz 2000 (USA) (Rev 1); Snowboard Kids 2 (USA); Space Invaders (USA); Starshot - Space Circus Fever (USA) (En,Fr,Es); Sydney 2000 (USA prototype); Virtual Pool 64 (USA)
- **libgultra_rom 2.0K-L** (9): Batman Beyond - Return of the Joker (USA); Cruis'n Exotica (USA); John Romero's Daikatana (USA); Power Rangers - Lightspeed Rescue (USA); Razor Freestyle Scooter (USA); Scooby-Doo! - Classic Creep Capers (USA) (Rev 1); South Park Rally (USA); Tarzan (USA); Tigger's Honey Hunt (USA)
- **libultra_rom 2.0D-H** (9): BattleTanx - Global Assault (USA); Cruis'n USA (USA) (Rev 2); Knife Edge - Nose Gunner (USA); Milo's Astro Lanes (USA); Nagano Winter Olympics '98 (USA); New Tetris, The (USA); Robotron 64 (USA); Tetrisphere (USA); Wetrix (USA) (En,Fr,De,Es,It,Nl)
- **libultra_rom 2.0D-I** (15): AeroGauge (USA); Automobili Lamborghini (USA); BattleTanx (USA); Beetle Adventure Racing! (USA) (En,Fr,De); Chopper Attack (USA); Clay Fighter 63 1-3 (USA); Jeopardy! (USA); Killer Instinct Gold (USA) (Rev 2); Madden Football 64 (USA); Pilotwings 64 (USA); Quest 64 (USA); Superman - The New Superman Adventures (USA); Virtual Chess 64 (USA) (En,Fr,Es); Wheel of Fortune (USA); Wipeout 64 (USA)
- **libultra_rom 2.0J** (1): Big Mountain 2000 (USA)
- **libultra_rom 2.0J-K** (1): Duck Dodgers Starring Daffy Duck (USA) (En,Fr,Es)

### By graphics microcode

- **F3DEX 1.21** (5): Automobili Lamborghini (USA); BattleTanx (USA); Nagano Winter Olympics '98 (USA); Robotron 64 (USA); Virtual Chess 64 (USA) (En,Fr,Es)
- **F3DEX 1.23** (14): AeroGauge (USA); Bug's Life, A (USA); Charlie Blast's Territory (USA); Earthworm Jim 3D (USA); Forsaken 64 (USA); Hercules - The Legendary Journeys (USA); Powerpuff Girls, The - Chemical X-Traction (USA); Quest 64 (USA); Rugrats - Scavenger Hunt (USA); Sesame Street - Elmo's Letter Adventure (USA); Sesame Street - Elmo's Number Journey (USA); Superman - The New Superman Adventures (USA); Tom and Jerry in Fists of Furry (USA); Virtual Pool 64 (USA)
- **F3DEX 2.04 fifo** (1): CyberTiger (USA)
- **F3DEX 2.05 fifo** (3): Knife Edge - Nose Gunner (USA); NFL Blitz (USA); Snowboard Kids 2 (USA)
- **F3DEX 2.06 fifo** (2): Asteroids Hyper 64 (USA); Hercules - The Legendary Journeys (USA)
- **F3DEX 2.07 fifo** (3): BattleTanx - Global Assault (USA); Destruction Derby 64 (USA); Tom Clancy's Rainbow Six (USA)
- **F3DEX 2.08 fifo** (12): Bassmasters 2000 (USA); Batman Beyond - Return of the Joker (USA); Cruis'n Exotica (USA); John Romero's Daikatana (USA); Monopoly (USA); NFL Blitz 2000 (USA) (Rev 1); Razor Freestyle Scooter (USA); Scooby-Doo! - Classic Creep Capers (USA) (Rev 1); Space Invaders (USA); Sydney 2000 (USA prototype); Tarzan (USA); Tigger's Honey Hunt (USA)
- **F3DEX 2.08 xbus** (2): Power Rangers - Lightspeed Rescue (USA); South Park Rally (USA)
- **F3DEX.NoN (version unspecified)** (1): Knockout Kings 2000 (USA)
- **F3DEX.NoN 1.21** (3): Clay Fighter - Sculptor's Cut (USA); Clay Fighter 63 1-3 (USA); Wetrix (USA) (En,Fr,De,Es,It,Nl)
- **F3DEX.NoN 1.23** (2): AeroGauge (USA); Quake II (USA)
- **F3DEX.NoN 2.03 fifo** (1): Starshot - Space Circus Fever (USA) (En,Fr,Es)
- **F3DEX.NoN 2.04 fifo** (1): CyberTiger (USA)
- **F3DEX.NoN 2.05 fifo** (3): Armorines - Project S.W.A.R.M. (USA); Carmageddon 64 (USA); New Tetris, The (USA)
- **F3DEX.NoN 2.06 fifo** (1): Big Mountain 2000 (USA)
- **F3DEX.NoN 2.07 fifo** (2): Beetle Adventure Racing! (USA) (En,Fr,De); Tom Clancy's Rainbow Six (USA)
- **F3DEX.NoN 2.07 xbus** (1): Beetle Adventure Racing! (USA) (En,Fr,De)
- **F3DEX.NoN 2.08 fifo** (4): 40 Winks (USA) (Piko Interactive); Duck Dodgers Starring Daffy Duck (USA) (En,Fr,Es); Monopoly (USA); Razor Freestyle Scooter (USA)
- **F3DEX.Rej 2.06 fifo** (1): Hercules - The Legendary Journeys (USA)
- **F3DEX.Rej 2.07 fifo** (1): Beetle Adventure Racing! (USA) (En,Fr,De)
- **F3DEX.Rej 2.07 xbus** (1): Beetle Adventure Racing! (USA) (En,Fr,De)
- **F3DEX.Rej 2.08 fifo** (2): Monopoly (USA); Razor Freestyle Scooter (USA)
- **F3DLP.Rej 1.21** (3): Clay Fighter - Sculptor's Cut (USA); Clay Fighter 63 1-3 (USA); Robotron 64 (USA)
- **F3DLP.Rej 1.23** (3): Hercules - The Legendary Journeys (USA); Quake II (USA); Virtual Pool 64 (USA)
- **F3DLX 1.21** (2): Milo's Astro Lanes (USA); Wipeout 64 (USA)
- **F3DLX 1.23** (4): Bug's Life, A (USA); Ready 2 Rumble Boxing (USA); Ready 2 Rumble Boxing - Round 2 (USA); WCW Nitro (USA)
- **F3DLX.NoN 1.21** (2): Clay Fighter - Sculptor's Cut (USA); Clay Fighter 63 1-3 (USA)
- **F3DLX.NoN 1.23** (2): Brunswick Circuit Pro Bowling (USA); Penny Racers (USA)
- **F3DLX.Rej 1.21** (2): Clay Fighter - Sculptor's Cut (USA); Clay Fighter 63 1-3 (USA)
- **F3DLX.Rej 2.03 fifo** (1): Starshot - Space Circus Fever (USA) (En,Fr,Es)
- **F3DLX.Rej 2.05 fifo** (2): Knife Edge - Nose Gunner (USA); NFL Blitz (USA)
- **F3DLX.Rej 2.06 fifo** (2): Big Mountain 2000 (USA); Hercules - The Legendary Journeys (USA)
- **F3DLX.Rej 2.08 fifo** (4): Monopoly (USA); NFL Blitz 2000 (USA) (Rev 1); Razor Freestyle Scooter (USA); Space Invaders (USA)
- **L3DEX 1.21** (1): Wipeout 64 (USA)
- **L3DEX 1.23** (5): Forsaken 64 (USA); Penny Racers (USA); Ready 2 Rumble Boxing (USA); Ready 2 Rumble Boxing - Round 2 (USA); Virtual Pool 64 (USA)
- **L3DEX 2.04 fifo** (1): CyberTiger (USA)
- **L3DEX 2.05 fifo** (1): Armorines - Project S.W.A.R.M. (USA)
- **L3DEX 2.06 fifo** (1): Asteroids Hyper 64 (USA)
- **L3DEX 2.07 fifo** (1): Tom Clancy's Rainbow Six (USA)
- **L3DEX 2.08 fifo** (4): Monopoly (USA); Razor Freestyle Scooter (USA); Scooby-Doo! - Classic Creep Capers (USA) (Rev 1); Space Invaders (USA)
- **L3DEX 2.08 xbus** (1): South Park Rally (USA)
- **none read** (4): Killer Instinct Gold (USA) (Rev 2); Madden Football 64 (USA); Namco Museum 64 (USA); South Park - Chef's Luv Shack (USA)
- **S2DEX 1.06** (1): Carmageddon 64 (USA)
- **S2DEX 1.07** (1): Big Mountain 2000 (USA)
- **S2DEX 2.04 fifo** (1): CyberTiger (USA)
- **S2DEX 2.05 fifo** (1): Snowboard Kids 2 (USA)
- **S2DEX 2.07 fifo** (1): Destruction Derby 64 (USA)
- **S2DEX 2.08 fifo** (2): Monopoly (USA); Razor Freestyle Scooter (USA)
- **SW 2.0D** (2): Cruis'n USA (USA) (Rev 2); Pilotwings 64 (USA)
- **SW 2.0H** (7): Chopper Attack (USA); Jeopardy! (USA); Midway's Greatest Arcade Hits - Volume 1 (USA); Tetrisphere (USA); WCW Nitro (USA); Wheel of Fortune (USA); Wipeout 64 (USA)

### By compiler family (largest share)

- **ido** (18): AeroGauge (USA); Automobili Lamborghini (USA); Beetle Adventure Racing! (USA) (En,Fr,De); Big Mountain 2000 (USA); Chopper Attack (USA); Clay Fighter 63 1-3 (USA); Cruis'n USA (USA) (Rev 2); Duck Dodgers Starring Daffy Duck (USA) (En,Fr,Es); Killer Instinct Gold (USA) (Rev 2); Knife Edge - Nose Gunner (USA); Nagano Winter Olympics '98 (USA); New Tetris, The (USA); Pilotwings 64 (USA); Quest 64 (USA); Robotron 64 (USA); Superman - The New Superman Adventures (USA); Tetrisphere (USA); Virtual Chess 64 (USA) (En,Fr,Es)
- **kmc** (54): 40 Winks (USA) (Piko Interactive); Armorines - Project S.W.A.R.M. (USA); Asteroids Hyper 64 (USA); Bassmasters 2000 (USA); Batman Beyond - Return of the Joker (USA); BattleTanx (USA); BattleTanx - Global Assault (USA); Brunswick Circuit Pro Bowling (USA); Bug's Life, A (USA); Carmageddon 64 (USA); Charlie Blast's Territory (USA); Clay Fighter - Sculptor's Cut (USA); Cruis'n Exotica (USA); CyberTiger (USA); Destruction Derby 64 (USA); Earthworm Jim 3D (USA); Forsaken 64 (USA); Hercules - The Legendary Journeys (USA); Jeopardy! (USA); John Romero's Daikatana (USA); Knockout Kings 2000 (USA); Madden Football 64 (USA); Midway's Greatest Arcade Hits - Volume 1 (USA); Milo's Astro Lanes (USA); Monopoly (USA); Namco Museum 64 (USA); NFL Blitz (USA); NFL Blitz 2000 (USA) (Rev 1); Penny Racers (USA); Power Rangers - Lightspeed Rescue (USA); Powerpuff Girls, The - Chemical X-Traction (USA); Quake II (USA); Razor Freestyle Scooter (USA); Ready 2 Rumble Boxing (USA); Ready 2 Rumble Boxing - Round 2 (USA); Rugrats - Scavenger Hunt (USA); Scooby-Doo! - Classic Creep Capers (USA) (Rev 1); Sesame Street - Elmo's Letter Adventure (USA); Sesame Street - Elmo's Number Journey (USA); Snowboard Kids 2 (USA); South Park - Chef's Luv Shack (USA); South Park Rally (USA); Space Invaders (USA); Starshot - Space Circus Fever (USA) (En,Fr,Es); Sydney 2000 (USA prototype); Tarzan (USA); Tigger's Honey Hunt (USA); Tom and Jerry in Fists of Furry (USA); Tom Clancy's Rainbow Six (USA); Virtual Pool 64 (USA); WCW Nitro (USA); Wetrix (USA) (En,Fr,De,Es,It,Nl); Wheel of Fortune (USA); Wipeout 64 (USA)

## Verified project builds

The title projects establish compiler lanes and ownership at a finer scope than the automatic survey. A cartridge can compare byte for byte while preserving header, asset, or program bytes. The evidence column records the scope of each result.

| Game | Verified compiler lanes and build scope | Evidence |
|---|---|---|
| BattleTanx | KMC GCC 2.7.2, IDO and SN Systems GCC 2.8.0. The USA Rev 0 build verifies 1,738 catalogued functions and 153,924 initialized data bytes. `make rebuild-rom` reproduces the 8 MiB cartridge with original metadata and assets. | [Verification](https://github.com/TheGh0stShip/BattleTanx/blob/main/docs/VERIFICATION.md) |
| BattleTanx: Global Assault | KMC GCC 2.7.2 and IDO 5.3, with libultra 2.0I witnesses and an exact F3DEX FIFO 2.07 build. A clean USA Rev 0 build reproduced all 8,388,608 bytes. The scoped ledger covers 1,879 functions and 115,617 initialized data bytes. Preserved RSP payloads, unlinked Steps bytes and asset inputs are recorded separately. | [Build and provenance](https://github.com/TheGh0stShip/BattleTanx-Global-Assault) |
| Jeopardy! | KMC GCC 2.7.2, predominantly without optimisation, and SGI IDO. A direct Kit invocation rebuilt 805 function units and 179 data sources with zero raw bytes in the 599,560-byte main image. The 4 MiB cartridge matched exactly with 3,594,744 bytes of preserved inputs outside that image. | [Kit replay and title build](JEOPARDY_LINK_RECONCILIATION.md) · [Project](https://github.com/TheGh0stShip/Jeopardy-N64) |
| Nagano Winter Olympics '98 | IDO 5.3, IDO 7.1 and KMC GCC 2.7.2. The USA Rev 0 project verifies 1,470 functions and 129,824 initialized data bytes. It separately records reproducible asset-container round trips and a complete physical ROM inventory. A single source-to-cartridge Kit replay remains unverified. | [Project and compiler findings](https://github.com/TheGh0stShip/Nagano-Winter-Olympics-98-N64) |
| Rugrats Scavenger Hunt | KMC GCC 2.7.2, SN Systems GCC 2.8 and IDO 5.3. The USA Rev 0 project verifies 1,270 CPU functions, 323,752 executable bytes and a separate 16,453,464-byte non-code round trip. The combined source cartridge build remains unverified here. | [Project verification](https://github.com/TheGh0stShip/Rugrats-Scavenger-Hunt) |
| Sesame Street: Elmo's Letter Adventure | KMC GCC 2.7.2 and IDO 7.1/5.3 for speech code. The catalogue covers 964 functions. A clean replay on a second host reproduced the 8 MiB cartridge with the retail ROM inaccessible during the build. | [Build and provenance](https://github.com/TheGh0stShip/Sesame-Street-Elmos-Letter-Adventure-N64) |
| Sesame Street: Elmo's Number Journey | KMC GCC 2.7.2 and IDO 7.1/5.3 for speech code. The catalogue covers 973 functions. A clean replay on a second host reproduced the 8 MiB cartridge with the retail ROM inaccessible during the build. | [Build and provenance](https://github.com/TheGh0stShip/Sesame-Street-Elmos-Number-Journey-N64) |
| Wheel of Fortune | KMC GCC 2.7.2 without optimisation and an IDO-built SDK component. The archived exact 4 MiB build uses 618 source objects for 775 catalogued functions. It preserves 266,900 main-image bytes. The seven names assigned to a sentinel have no relocation references in the archived objects. Three source files in the current tree still need fresh replay against that receipt. | [Link receipt](https://github.com/TheGh0stShip/Wheel-of-Fortune-N64/blob/main/RELINK.json) · [Cartridge receipt](https://github.com/TheGh0stShip/Wheel-of-Fortune-N64/blob/main/CARTRIDGE.json) |
| Madden Football 64 | KMC GCC 2.7.2 at `-O2` for much of the game and IDO-built SDK code. The tracked program spans a loader, resident image and overlays. The latest verified coverage is 950,584 matching C bytes and 106,183 bytes still needed for a complete source link. | [Project and progress](https://github.com/TheGh0stShip/Madden-64) |
| Superman 64 | The retail cartridge is byte-identical in the conventional and Kit build profiles. The audited resident catalogue contains 1,056 functions, with 529 matched in C. The source-coverage denominator and inherited assembly policy are documented by the project. | [Kit verification and progress](https://github.com/TheGh0stShip/Superman-64/blob/main/docs/n64dk-verification.md) |
| Sydney 2000 (USA prototype) | KMC GCC for the resident image and SN Systems GCC for overlays, including byte-matching C++ from GCC 2.8.1. The project verifies all 743 resident extents and an exact 32 MiB reconstruction. Overlay source recovery remains in progress. | [Prototype project](https://github.com/TheGh0stShip/Sydney-2000-N64-Prototype) |

Batman Beyond: Return of the Joker, Charlie Blast's Territory, Milo's Astro Lanes and Virtual Pool 64 have survey rows above. Their public project repositories currently have no published source or build records to verify.

### Sesame Street completed-project findings

The final Letter and Number projects are conventional matching-decompilation trees rather than loose verification sources. After a one-time extraction from a user-supplied ROM, `make` compiles and assembles the sources, links the program, re-encodes the extracted assets, builds the cartridge image and checks its SHA-1 without reading the base ROM again.

- Code is entirely rebuilt from source. Letter has 912 C files and 22 assembly files; Number has 921 C files and 22 assembly files.
- The projects use 183 and 182 libultra source files, respectively, on SDK headers. Shared headers cover the audio library, speech-codec stream, maths library and named game-actor classes.
- Of the former assembly-assisted set, 52 routines per title are proven original hand-written assembly and are grouped into their original assembly units. `strcpy` was recovered as matching C. One function per title still requires an inline empty assembly statement to preserve the original register allocation.
- The DOS gzip 1.2.4 small-memory recipe reproduces all 16 compressed level streams exactly. Together with the other encoders, this removes the largest former verbatim-data exception from the whole-ROM pipeline.
- Source quality is improved but not fully human-restored: 281 private structure definitions remain in 128 Letter files and 326 remain in 140 Number files; many symbols remain address-based; functions have not yet been regrouped into their original translation units.
- A small amount of extracted state remains explicit data because decoded meaning does not uniquely determine the original bytes: ADPCM frame headers, clamped audio frames, boot/microcode tables, ROM-header fields and small untyped arrays. These bytes are produced from the extracted project inputs, not copied from the ROM during `make`.
- The completed rebuild exposed and corrected two semantic lifting errors: a game function in each title used `+1.0` where the ROM has `-1.0`, and three callers had `sin`/`cos` reversed.

## Known limits

- Not the whole library, and mostly one region per game.
- The compiler column is a family. Do not read a version or optimisation level into it.
- Titles marked (packed) keep their program compressed; their SDK and compiler answers cover only what could be unpacked.
- Middleware detection looks for a handful of names as text and misses anything that does not name itself.
- Audio driver versions are not in this cut.
