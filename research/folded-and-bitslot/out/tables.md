
### Lattice estimator

| instance | unknowns | sigma | cheapest attack (MATZOV gates, log2) | primal uSVP | block size | Core-SVP uSVP | Core-SVP dual hybrid | attacks run |
|---|---|---|---|---|---|---|---|---|
| reference ML-KEM-512 key | 512 | D(σ=1.22) | 139.7 (dual_hybrid) | 143.8 | 406 | 118.5 | 115.5 | 10 |
| reference ML-KEM-1024 key | 1024 | D(σ=1.00) | 262.3 (dual_hybrid) | 275.1 | 874 | 255.2 | 241.8 | 10 |
| outsider S=4 | 768 | D(σ=1.00) | 196.4 (dual_hybrid) | 204.9 | 624 | 182.2 | 174.3 | 10 |
| outsider S=6 | 768 | D(σ=1.22) | 207.2 (dual_hybrid) | 215.0 | 660 | 192.7 | 184.9 | 10 |
| outsider S=8 | 768 | D(σ=1.41) | 214.3 (dual_hybrid) | 222.8 | 688 | 200.9 | 192.5 | 10 |
| outsider S=10 | 768 | D(σ=1.58) | 220.7 (dual_hybrid) | 228.9 | 710 | 207.3 | 212.0 | 10 |
| outsider S=12 | 768 | D(σ=1.73) | 229.9 (bdd) | 234.2 | 729 | 212.9 | 217.8 | 10 |
| outsider S=16 | 768 | D(σ=2.00) | 238.5 (bdd) | 243.1 | 761 | 222.2 | 252.3 | 10 |
| coalition f S=4 geo | 749 | D(σ=0.79) | 180.6 (dual_hybrid) | 189.3 | 568 | 165.9 | 157.7 | 10 |
| coalition f S=6 geo | 766 | D(σ=0.98) | 194.3 (dual_hybrid) | 203.2 | 618 | 180.5 | 172.3 | 10 |
| coalition f S=8 geo | 768 | D(σ=1.13) | 202.5 (dual_hybrid) | 211.1 | 646 | 188.6 | 181.2 | 10 |
| coalition f S=10 geo | 768 | D(σ=1.27) | 208.4 (dual_hybrid) | 217.2 | 668 | 195.1 | 187.0 | 10 |
| coalition f S=12 geo | 768 | D(σ=1.40) | 213.4 (dual_hybrid) | 222.2 | 686 | 200.3 | 191.9 | 10 |
| coalition f S=16 geo | 768 | D(σ=1.62) | 222.1 (dual_hybrid) | 230.3 | 715 | 208.8 | 200.6 | 10 |
| coalition f S=24 geo | 768 | D(σ=1.99) | 238.2 (bdd) | 242.8 | 760 | 221.9 | 250.4 | 10 |
| coalition 2f S=4 geo | 466 | D(σ=0.61) | 107.7 (dual_hybrid) | 112.3 | 293 | 85.6 | 83.0 | 10 |
| coalition 2f S=6 geo | 634 | D(σ=0.70) | 148.6 (dual_hybrid) | 155.7 | 448 | 130.8 | 125.0 | 10 |
| coalition 2f S=8 geo | 709 | D(σ=0.79) | 170.4 (dual_hybrid) | 178.9 | 531 | 155.1 | 147.8 | 10 |
| coalition 2f S=10 geo | 742 | D(σ=0.87) | 183.3 (dual_hybrid) | 191.8 | 577 | 168.5 | 160.9 | 10 |
| coalition 2f S=12 geo | 756 | D(σ=0.96) | 190.8 (dual_hybrid) | 199.6 | 605 | 176.7 | 168.5 | 10 |
| coalition 2f S=16 geo | 766 | D(σ=1.12) | 201.4 (dual_hybrid) | 209.7 | 641 | 187.2 | 179.9 | 10 |
| coalition 2f S=24 geo | 768 | D(σ=1.38) | 212.8 (dual_hybrid) | 221.6 | 684 | 199.7 | 191.4 | 10 |
| coalition 2f S=4 every unknown one bit | 466 | D(σ=0.50, μ=0.50) | 101.8 (dual_hybrid) | 107.6 | 276 | 80.6 |  | 6 |
| coalition 2f S=8 every unknown one bit | 709 | D(σ=0.50, μ=0.50) | 151.3 (dual_hybrid) | 161.4 | 468 | 136.7 |  | 6 |
| coalition 2f S=12 every unknown one bit | 756 | D(σ=0.50, μ=0.50) | 160.9 (dual_hybrid) | 172.3 | 507 | 148.0 |  | 6 |

### Unpacked, n = 100, f = 33, all shares present (372 runs, 372 recovered)

| degree | silent | wrong | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|
| 66 | 0 | 33 | 0 | 33 | 33 | 45 | 45 | LLL 36, enumeration 9 |
| 65 | 0 | 33 | 1 | 16 | 16 | 45 | 45 | LLL 21, direct 3, enumeration 21 |
| 64 | 0 | 33 | 2 | 11 | 11 | 45 | 45 | LLL 18, direct 3, enumeration 24 |
| 63 | 0 | 33 | 3 | 8 | 8 | 45 | 45 | direct 3, enumeration 42 |
| 61 | 0 | 33 | 5 | 5 | 5 | 45 | 45 | direct 3, enumeration 42 |
| 56 | 0 | 33 | 10 | 3 | 3 | 45 | 45 | direct 6, enumeration 39 |
| 50 | 0 | 33 | 16 | 1 | 1 | 39 | 39 | direct 3, enumeration 36 |
| 34 | 0 | 33 | 32 | 1 | 1 | 39 | 39 | direct 6, enumeration 33 |
| 33 | 0 | 33 | 33 | 0 | 0 | 24 | 24 | direct 24 |

Runs per pattern (and how many of them reached the bound): garbage 27 (3), frame 27 (6), frame_other 27 (9), frame_rank1 27 (6), frame_other_rank1 27 (6), mixed 27 (3), rank 87 (36), poly 27 (6), coords 24 (24), short_s 24 (24), vanish 24 (24), split 24 (24).

### Unpacked, n = 2000, f = 666, all shares present (137 runs, 137 recovered)

| degree | silent | wrong | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|
| 1323 | 0 | 666 | 10 | 60 | 60 | 22 | 22 | LLL 13, direct 2, enumeration 7 |
| 1267 | 0 | 666 | 66 | 9 | 9 | 22 | 22 | direct 2, enumeration 20 |
| 1222 | 0 | 666 | 111 | 5 | 5 | 22 | 22 | direct 4, enumeration 18 |
| 1111 | 0 | 666 | 222 | 2 | 2 | 22 | 22 | direct 4, enumeration 18 |
| 668 | 0 | 666 | 665 | 1 | 1 | 18 | 18 | direct 3, enumeration 15 |
| 667 | 0 | 666 | 666 | 0 | 0 | 9 | 9 | direct 9 |
| 1327 | 0 | 666 | 6 | 95 | 95 | 22 | 22 | BKZ-20 6, BKZ-30 7, direct 2, enumeration 7 |

Runs per pattern (and how many of them reached the bound): garbage 7 (0), frame 7 (1), frame_other 7 (0), frame_rank1 7 (1), frame_other_rank1 7 (1), mixed 7 (0), rank 46 (14), poly 7 (1), coords 6 (6), short_s 12 (12), vanish 12 (12), split 12 (12).

### Unpacked, n = 100, silent validators (81 runs, 81 recovered)

| degree | silent | wrong | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|
| 63 | 5 | 28 | 3 | 7 | 7 | 24 | 24 | direct 6, enumeration 18 |
| 63 | 17 | 16 | 3 | 4 | 4 | 24 | 24 | direct 6, enumeration 18 |
| 63 | 33 | 0 | 3 | 0 | 0 | 1 | 1 | direct 1 |
| 56 | 0 | 33 | 10 | 3 | 3 | 8 | 8 | direct 2, enumeration 6 |
| 56 | 5 | 33 | 5 | 5 | 5 | 8 | 8 | direct 2, enumeration 6 |
| 56 | 9 | 33 | 1 | 16 | 16 | 8 | 8 | LLL 4, direct 2, enumeration 2 |
| 56 | 10 | 33 | 0 | 33 | 33 | 8 | 8 | LLL 6, enumeration 2 |

Runs per pattern (and how many of them reached the bound): garbage 13 (2), frame 4 (0), frame_other 4 (0), frame_rank1 12 (0), frame_other_rank1 4 (0), mixed 4 (0), rank 24 (12), poly 4 (0), coords 4 (4), short_s 8 (8).

### Packed (interleaved), n = 100, 33 wrong shares (108 runs, 108 recovered)

| secrets per polynomial | share (elements, bytes) | degree | privacy | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|---|
| 2 | 384, 576 | 58 | 57 (1.73 f) | 8 | 6 | 6 | 12 | 12 | direct 2, enumeration 10 |
| 3 | 256, 384 | 56 | 54 (1.64 f) | 10 | 9 | 9 | 12 | 12 | direct 4, enumeration 8 |
| 4 | 192, 288 | 50 | 47 (1.42 f) | 16 | 4 | 4 | 12 | 12 | direct 2, enumeration 10 |
| 8 | 96, 144 | 50 | 43 (1.30 f) | 16 | 8 | 8 | 12 | 12 | direct 2, enumeration 10 |
| 4 | 192, 288 | 60 | 57 (1.73 f) | 6 | 16 | 16 | 12 | 12 | LLL 4, direct 2, enumeration 6 |
| 8 | 96, 144 | 63 | 56 (1.70 f) | 3 | 64 | 64 | 12 | 12 | LLL 4, direct 2, enumeration 6 |
| 16 | 48, 72 | 61 | 46 (1.39 f) | 5 | 80 | 80 | 12 | 12 | BKZ-20 2, LLL 8, direct 2 |
| 24 | 32, 48 | 60 | 37 (1.12 f) | 6 | 96 | 96 | 12 | 12 | BKZ-20 2, BKZ-30 2, LLL 6, direct 2 |
| 32 | 24, 36 | 56 | 25 (0.76 f) | 10 | 96 | 96 | 12 | 12 | BKZ-20 1, BKZ-30 1, LLL 6, direct 4 |

### Packed (interleaved), n = 2000, 666 wrong shares (25 runs, 25 recovered)

| secrets per polynomial | share (elements, bytes) | degree | privacy | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|---|
| 8 | 96, 144 | 1260 | 1253 (1.88 f) | 73 | 72 | 72 | 5 | 5 | LLL 1, direct 2, enumeration 2 |
| 16 | 48, 72 | 1200 | 1185 (1.78 f) | 133 | 64 | 64 | 5 | 5 | LLL 4, direct 1 |
| 32 | 24, 36 | 1001 | 970 (1.46 f) | 332 | 64 | 64 | 5 | 5 | LLL 3, direct 2 |
| 8 | 96, 144 | 1000 | 993 (1.49 f) | 333 | 8 | 8 | 5 | 5 | direct 3, enumeration 2 |
| 32 | 24, 36 | 1112 | 1081 (1.62 f) | 221 | 96 | 96 | 5 | 5 | BKZ-30 1, LLL 2, direct 2 |

### Folded, n = 100, 33 wrong bundles (38 runs, 38 recovered)

| bundle m | slots w | share (elements, bytes) | K | privacy | s | list bound | polynomials listed, by pattern of the wrong bundles | largest space dimension | recovered |
|---|---|---|---|---|---|---|---|---|---|
| 24 | 256 | 72, 108 | 1234 | 40 (1.21 f) | 4 | 10 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 2 (1 secret), two 3, three 3 | 2 | 8 of 8 |
| 16 | 128 | 96, 144 | 784 | 41 (1.24 f) | 3 | 5 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 2 (1 secret), two 1, three not constructible | 2 | 7 of 7 |
| 32 | 128 | 192, 288 | 1704 | 49 (1.48 f) | 4 | 10 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 2 (1 secret), two 3, three 3 | 2 | 8 of 8 |
| 8 | 64 | 96, 144 | 354 | 36 (1.09 f) | 2 | 2 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 2 (1 secret), two 1, three not constructible | 1 | 7 of 7 |
| 24 | 768 | 24, 36 | 1234 | 19 (0.58 f) | 4 | 10 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 1, two 3, three 3 | 2 | 8 of 8 |

### Selection step alone, generic cosets, first run (fixed choice of coordinates)

| coset dimension | lattice dimension | recovered | reduction that found the key | seconds |
|---|---|---|---|---|
| 33 | 112 | 2 of 2 | LLL, LLL | 1.77, 0.95 |
| 50 | 137 | 2 of 2 | LLL, LLL | 1.76, 1.55 |
| 66 | 158 | 2 of 2 | LLL, LLL | 3.29, 5.57 |
| 80 | 173 | 2 of 2 | LLL, BKZ-20 | 6.35, 7.23 |
| 90 | 184 | 2 of 2 | BKZ-20, BKZ-20 | 11.61, 7.16 |
| 100 | 194 | 2 of 2 | BKZ-30, BKZ-30 | 15.08, 14.28 |
| 110 | 203 | 2 of 2 | BKZ-40, BKZ-40 | 452.29, 45.73 |
| 120 | 212 | 1 of 1 | BKZ-40 | 516.46 |

### Selection step alone, generic cosets, second run (random choice of coordinates)

| coset dimension | lattice dimension | recovered | reduction that found the key | seconds |
|---|---|---|---|---|
| 50 | 137 | 2 of 2 | LLL, LLL | 1.86, 1.85 |
| 66 | 158 | 2 of 2 | LLL, LLL | 2.3, 2.29 |
| 80 | 173 | 2 of 2 | BKZ-20, BKZ-20 | 5.02, 4.62 |
| 90 | 184 | 2 of 2 | BKZ-20, BKZ-20 | 7.09, 5.68 |
| 100 | 194 | 1 of 1 | BKZ-30 | 252.46 |

### Times, best of three

| decoder | case | dimension | candidates step, s | selection step, s | recovered |
|---|---|---|---|---|---|
| unpacked | n = 100, degree 2f - 3, rank 8 | 8 (enumeration) | 0.00 | 0.27 | True |
| unpacked | n = 100, degree 2f - 2, rank 12 | 9 (enumeration) | 0.00 | 1.32 | True |
| unpacked | n = 100, degree 2f - 0, garbage  | 33 (LLL) | 0.00 | 0.60 | True |
| unpacked | n = 2000, degree 2f - 65, rank 9 | 9 (enumeration) | 0.67 | 1.06 | True |
| unpacked | n = 2000, degree 2f - 9, garbage  | 0 (direct) | 0.46 | 0.00 | True |
| unpacked | n = 2000, degree 2f - 9, rank 60 | 60 (LLL) | 0.33 | 1.56 | True |
| packed | n = 100, 8 secrets per polynomial, D = 16, rank 1 | 8 (enumeration) | 0.01 | 0.24 | True |
| packed | n = 2000, 8 secrets per polynomial, D = 73, rank 9 | 72 (LLL) | 4.74 | 2.02 | True |
| folded | n = 100, m = 24, w = 256, garbage | 0 (list 1) | 2.41 | 0.75 | True |
| folded | n = 100, m = 16, w = 128, second | 1 (list 2) | 0.96 | 0.60 | True |
| folded | n = 100, m = 8, w = 64, garbage | 0 (list 1) | 0.15 | 0.06 | True |
