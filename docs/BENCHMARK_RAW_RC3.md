# MoonTLCP RC3 基准原始输出摘要（2026-12-25）

- 工具链：`moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9` / `moonrun 0.1.20261218`
- 主机：Windows 11 x86_64（P16-PRO）
- OpenSSL：`OpenSSL 3.5.6 7 Apr 2026`（`/mingw64/bin/openssl`）
- 负载条件：3 次独立运行，测量期间未并发运行其他构建/测试；`moon bench` 每项每次 10 组采样；`openssl speed -seconds 2`。
- 说明：表中每列为一次独立运行的 `moon bench` 均值（`mean`）；`mean/median/stdev` 为 3 次运行均值的统计量。`moon bench` 单次运行内部的 `mean ± σ` 见原始日志（本摘要未逐项展开 σ）。OpenSSL 列为 `16384 bytes` 列吞吐（MB/s，十进制 10^6）。
- 原始日志目录（本机）：`~/.capy/work/bench-rc3/`（`wasm-v050-run{1,2,3}.txt`、`native-v050-run{1,2,3}.txt`、`wasm-v041-run{1,2,3}.txt`、`native-v041-run{1,2,3}.txt`、`openssl-*-run{1,2,3}.txt`、`tau-*-run{1,2,3}.txt`）。

#### wasm v0.5.0
| benchmark | run1 | run2 | run3 | mean | median | stdev |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| SM3 1KB | 17.53 µs | 17.20 µs | 17.26 µs | 17.33 µs | 17.26 µs | 175.78 ns |
| SM3 16KB | 252.34 µs | 253.99 µs | 256.08 µs | 254.14 µs | 253.99 µs | 1.87 µs |
| SM4-CBC encrypt 1KB | 49.61 µs | 49.39 µs | 49.74 µs | 49.58 µs | 49.61 µs | 176.92 ns |
| SM4-CBC encrypt 16KB | 774.71 µs | 778.52 µs | 777.84 µs | 777.02 µs | 777.84 µs | 2.03 µs |
| SM4-ECB encrypt 1KB | 29.69 µs | 30.00 µs | 30.26 µs | 29.98 µs | 30.00 µs | 285.37 ns |
| SM4-ECB encrypt 16KB | 465.71 µs | 461.11 µs | 466.30 µs | 464.37 µs | 465.71 µs | 2.84 µs |
| SM4-CTR encrypt 1KB | 33.25 µs | 33.42 µs | 33.63 µs | 33.43 µs | 33.42 µs | 190.35 ns |
| SM4-CTR encrypt 16KB | 526.25 µs | 537.03 µs | 523.16 µs | 528.81 µs | 526.25 µs | 7.28 µs |
| SM4-CBC decrypt 16KB | 523.90 µs | 531.30 µs | 522.17 µs | 525.79 µs | 523.90 µs | 4.85 µs |
| SM4-GCM encrypt 1KB | 53.91 µs | 54.52 µs | 53.88 µs | 54.10 µs | 53.91 µs | 361.16 ns |
| SM4-GCM encrypt 16KB | 795.98 µs | 808.00 µs | 800.00 µs | 801.33 µs | 800.00 µs | 6.12 µs |
| SM2 sign DER | 11.050 ms | 11.250 ms | 11.110 ms | 11.137 ms | 11.110 ms | 102.63 µs |
| SM2 verify DER | 18.540 ms | 18.510 ms | 18.250 ms | 18.433 ms | 18.510 ms | 159.48 µs |
| SM2 ASN.1 encrypt 48B | 22.300 ms | 23.150 ms | 22.580 ms | 22.677 ms | 22.580 ms | 433.17 µs |
| SM2 ASN.1 decrypt 48B | 11.300 ms | 11.390 ms | 11.400 ms | 11.363 ms | 11.390 ms | 55.08 µs |
| SM2 key exchange (GB/T 32918.3) | 23.300 ms | 23.340 ms | 23.150 ms | 23.263 ms | 23.300 ms | 100.17 µs |
| X.509 SM2 cert parse + verify | 19.010 ms | 19.120 ms | 33.590 ms | 23.907 ms | 19.120 ms | 8.386 ms |
| RecordLayer SM4-CBC-HMAC-SM3 seal+open 1KB | 157.98 µs | 157.22 µs | 155.76 µs | 156.99 µs | 157.22 µs | 1.13 µs |
| RecordLayer SM4-GCM seal+open 1KB | 123.01 µs | 115.83 µs | 117.59 µs | 118.81 µs | 117.59 µs | 3.74 µs |
| SM9 BN256 R-ate pairing e(P2, P1) | 81.330 ms | 75.130 ms | 91.720 ms | 82.727 ms | 81.330 ms | 8.383 ms |
| SM9 G1 scalar mul | 15.960 ms | 15.960 ms | 16.860 ms | 16.260 ms | 15.960 ms | 519.62 µs |
| SM9 G2 scalar mul | 43.180 ms | 43.180 ms | 72.290 ms | 52.883 ms | 43.180 ms | 16.807 ms |
| SM9 sign (GB/T 38635.2) | 269.780 ms | 241.140 ms | 243.720 ms | 251.547 ms | 243.720 ms | 15.843 ms |
| SM9 verify (GB/T 38635.2) | 495.400 ms | 347.650 ms | 341.030 ms | 394.693 ms | 347.650 ms | 87.277 ms |
| SM9 key exchange roundtrip (GB/T 38635.3) | 1.100 s | 809.090 ms | 810.680 ms | 906.590 ms | 810.680 ms | 167.500 ms |
| SM9 KEM encap+decap (GB/T 38635.4) | 442.420 ms | 338.390 ms | 335.490 ms | 372.100 ms | 338.390 ms | 60.916 ms |
| SM9 PKE KDF-XOR encrypt+decrypt | 362.240 ms | 347.360 ms | 351.760 ms | 353.787 ms | 351.760 ms | 7.644 ms |
| SM9 PKE SM4-ECB-PKCS7 encrypt+decrypt | 418.820 ms | 337.870 ms | 421.870 ms | 392.853 ms | 418.820 ms | 47.641 ms |
#### wasm v0.4.1 (f8a0ce3)
| benchmark | run1 | run2 | run3 | mean | median | stdev |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| SM3 1KB | 17.19 µs | 17.52 µs | 17.49 µs | 17.40 µs | 17.49 µs | 182.48 ns |
| SM3 16KB | 251.28 µs | 254.06 µs | 259.21 µs | 254.85 µs | 254.06 µs | 4.02 µs |
| SM4-CBC encrypt 1KB | 49.18 µs | 51.58 µs | 49.63 µs | 50.13 µs | 49.63 µs | 1.28 µs |
| SM4-CBC encrypt 16KB | 769.86 µs | 777.71 µs | 782.71 µs | 776.76 µs | 777.71 µs | 6.48 µs |
| SM4-ECB encrypt 1KB | 45.46 µs | 45.98 µs | 45.88 µs | 45.77 µs | 45.88 µs | 275.92 ns |
| SM4-ECB encrypt 16KB | 718.53 µs | 718.86 µs | 716.76 µs | 718.05 µs | 718.53 µs | 1.13 µs |
| SM4-CTR encrypt 1KB | 48.92 µs | 49.53 µs | 49.19 µs | 49.21 µs | 49.19 µs | 305.67 ns |
| SM4-CTR encrypt 16KB | 776.07 µs | 776.94 µs | 776.40 µs | 776.47 µs | 776.40 µs | 439.20 ns |
| SM4-CBC decrypt 16KB | 798.09 µs | 805.16 µs | 800.25 µs | 801.17 µs | 800.25 µs | 3.62 µs |
| SM4-GCM encrypt 1KB | 68.09 µs | 67.98 µs | 67.92 µs | 68.00 µs | 67.98 µs | 86.22 ns |
| SM4-GCM encrypt 16KB | 1.030 ms | 1.050 ms | 1.040 ms | 1.040 ms | 1.040 ms | 10.00 µs |
| SM2 sign DER | 11.220 ms | 11.500 ms | 11.010 ms | 11.243 ms | 11.220 ms | 245.83 µs |
| SM2 verify DER | 18.570 ms | 18.970 ms | 19.320 ms | 18.953 ms | 18.970 ms | 375.28 µs |
| SM2 ASN.1 encrypt 48B | 22.430 ms | 23.380 ms | 23.520 ms | 23.110 ms | 23.380 ms | 593.04 µs |
| SM2 ASN.1 decrypt 48B | 11.490 ms | 12.040 ms | 12.200 ms | 11.910 ms | 12.040 ms | 372.42 µs |
| SM2 key exchange (GB/T 32918.3) | 22.780 ms | 23.280 ms | 22.750 ms | 22.937 ms | 22.780 ms | 297.71 µs |
| X.509 SM2 cert parse + verify | 18.920 ms | 19.130 ms | 19.010 ms | 19.020 ms | 19.010 ms | 105.36 µs |
| RecordLayer SM4-CBC-HMAC-SM3 seal+open 1KB | 172.44 µs | 178.86 µs | 172.13 µs | 174.48 µs | 172.44 µs | 3.80 µs |
| RecordLayer SM4-GCM seal+open 1KB | 144.98 µs | 144.93 µs | 145.15 µs | 145.02 µs | 144.98 µs | 115.33 ns |
| SM9 BN256 R-ate pairing e(P2, P1) | 75.050 ms | 74.980 ms | 75.270 ms | 75.100 ms | 75.050 ms | 151.33 µs |
| SM9 G1 scalar mul | 15.300 ms | 15.720 ms | 16.000 ms | 15.673 ms | 15.720 ms | 352.33 µs |
| SM9 G2 scalar mul | 42.780 ms | 50.050 ms | 43.250 ms | 45.360 ms | 43.250 ms | 4.068 ms |
| SM9 sign (GB/T 38635.2) | 313.240 ms | 244.360 ms | 239.970 ms | 265.857 ms | 244.360 ms | 41.094 ms |
| SM9 verify (GB/T 38635.2) | 338.240 ms | 344.670 ms | 338.300 ms | 340.403 ms | 338.300 ms | 3.695 ms |
| SM9 key exchange roundtrip (GB/T 38635.3) | 810.380 ms | 825.270 ms | 798.850 ms | 811.500 ms | 810.380 ms | 13.246 ms |
| SM9 KEM encap+decap (GB/T 38635.4) | 339.590 ms | 338.410 ms | 334.820 ms | 337.607 ms | 338.410 ms | 2.484 ms |
| SM9 PKE KDF-XOR encrypt+decrypt | 336.350 ms | 335.170 ms | 340.220 ms | 337.247 ms | 336.350 ms | 2.642 ms |
| SM9 PKE SM4-ECB-PKCS7 encrypt+decrypt | 340.120 ms | 351.450 ms | 344.970 ms | 345.513 ms | 344.970 ms | 5.685 ms |
#### native v0.5.0
| benchmark | run1 | run2 | run3 | mean | median | stdev |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| SM3 1KB | 11.78 µs | 11.81 µs | 11.85 µs | 11.81 µs | 11.81 µs | 35.12 ns |
| SM3 16KB | 176.19 µs | 175.97 µs | 175.78 µs | 175.98 µs | 175.97 µs | 205.18 ns |
| SM4-CBC encrypt 1KB | 50.37 µs | 50.57 µs | 50.76 µs | 50.57 µs | 50.57 µs | 195.02 ns |
| SM4-CBC encrypt 16KB | 790.43 µs | 792.87 µs | 798.05 µs | 793.78 µs | 792.87 µs | 3.89 µs |
| SM4-ECB encrypt 1KB | 17.85 µs | 17.92 µs | 18.15 µs | 17.97 µs | 17.92 µs | 156.95 ns |
| SM4-ECB encrypt 16KB | 274.50 µs | 279.30 µs | 277.33 µs | 277.04 µs | 277.33 µs | 2.41 µs |
| SM4-CTR encrypt 1KB | 19.21 µs | 19.43 µs | 19.57 µs | 19.40 µs | 19.43 µs | 181.48 ns |
| SM4-CTR encrypt 16KB | 306.23 µs | 304.70 µs | 303.88 µs | 304.94 µs | 304.70 µs | 1.19 µs |
| SM4-CBC decrypt 16KB | 309.70 µs | 307.80 µs | 308.55 µs | 308.68 µs | 308.55 µs | 956.99 ns |
| SM4-GCM encrypt 1KB | 38.19 µs | 38.50 µs | 38.32 µs | 38.34 µs | 38.32 µs | 155.67 ns |
| SM4-GCM encrypt 16KB | 571.38 µs | 570.72 µs | 569.69 µs | 570.60 µs | 570.72 µs | 851.72 ns |
| SM2 sign DER | 11.600 ms | 11.780 ms | 11.760 ms | 11.713 ms | 11.760 ms | 98.66 µs |
| SM2 verify DER | 17.930 ms | 18.050 ms | 17.920 ms | 17.967 ms | 17.930 ms | 72.34 µs |
| SM2 ASN.1 encrypt 48B | 22.630 ms | 22.780 ms | 22.760 ms | 22.723 ms | 22.760 ms | 81.45 µs |
| SM2 ASN.1 decrypt 48B | 11.250 ms | 11.510 ms | 11.320 ms | 11.360 ms | 11.320 ms | 134.54 µs |
| SM2 key exchange (GB/T 32918.3) | 23.640 ms | 23.760 ms | 23.710 ms | 23.703 ms | 23.710 ms | 60.28 µs |
| X.509 SM2 cert parse + verify | 18.840 ms | 21.220 ms | 18.830 ms | 19.630 ms | 18.840 ms | 1.377 ms |
| RecordLayer SM4-CBC-HMAC-SM3 seal+open 1KB | 117.48 µs | 174.60 µs | 119.10 µs | 137.06 µs | 119.10 µs | 32.52 µs |
| RecordLayer SM4-GCM seal+open 1KB | 80.72 µs | 203.13 µs | 81.19 µs | 121.68 µs | 81.19 µs | 70.54 µs |
| SM9 BN256 R-ate pairing e(P2, P1) | 100.310 ms | 236.070 ms | 104.120 ms | 146.833 ms | 104.120 ms | 77.305 ms |
| SM9 G1 scalar mul | 21.370 ms | 24.050 ms | 23.880 ms | 23.100 ms | 23.880 ms | 1.501 ms |
| SM9 G2 scalar mul | 58.520 ms | 73.780 ms | 59.770 ms | 64.023 ms | 59.770 ms | 8.473 ms |
| SM9 sign (GB/T 38635.2) | 322.460 ms | 318.220 ms | 325.650 ms | 322.110 ms | 322.460 ms | 3.727 ms |
| SM9 verify (GB/T 38635.2) | 458.990 ms | 517.640 ms | 469.400 ms | 482.010 ms | 469.400 ms | 31.292 ms |
| SM9 key exchange roundtrip (GB/T 38635.3) | 1.070 s | 1.170 s | 1.100 s | 1.113 s | 1.100 s | 51.316 ms |
| SM9 KEM encap+decap (GB/T 38635.4) | 448.410 ms | 454.560 ms | 445.740 ms | 449.570 ms | 448.410 ms | 4.523 ms |
| SM9 PKE KDF-XOR encrypt+decrypt | 447.320 ms | 452.160 ms | 448.240 ms | 449.240 ms | 448.240 ms | 2.570 ms |
| SM9 PKE SM4-ECB-PKCS7 encrypt+decrypt | 447.930 ms | 447.170 ms | 468.440 ms | 454.513 ms | 447.930 ms | 12.067 ms |
#### native v0.4.1 (f8a0ce3)
| benchmark | run1 | run2 | run3 | mean | median | stdev |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| SM3 1KB | 11.34 µs | 11.32 µs | 11.42 µs | 11.36 µs | 11.34 µs | 52.92 ns |
| SM3 16KB | 165.80 µs | 164.31 µs | 165.79 µs | 165.30 µs | 165.79 µs | 857.38 ns |
| SM4-CBC encrypt 1KB | 50.27 µs | 50.79 µs | 50.88 µs | 50.65 µs | 50.79 µs | 329.29 ns |
| SM4-CBC encrypt 16KB | 792.09 µs | 792.38 µs | 799.72 µs | 794.73 µs | 792.38 µs | 4.32 µs |
| SM4-ECB encrypt 1KB | 49.10 µs | 48.78 µs | 49.12 µs | 49.00 µs | 49.10 µs | 190.79 ns |
| SM4-ECB encrypt 16KB | 773.65 µs | 764.62 µs | 769.64 µs | 769.30 µs | 769.64 µs | 4.52 µs |
| SM4-CTR encrypt 1KB | 49.54 µs | 49.60 µs | 49.55 µs | 49.56 µs | 49.55 µs | 32.15 ns |
| SM4-CTR encrypt 16KB | 789.58 µs | 799.17 µs | 790.86 µs | 793.20 µs | 790.86 µs | 5.21 µs |
| SM4-CBC decrypt 16KB | 808.45 µs | 803.53 µs | 806.35 µs | 806.11 µs | 806.35 µs | 2.47 µs |
| SM4-GCM encrypt 1KB | 68.66 µs | 69.29 µs | 69.00 µs | 68.98 µs | 69.00 µs | 315.33 ns |
| SM4-GCM encrypt 16KB | 1.070 ms | 1.060 ms | 1.060 ms | 1.063 ms | 1.060 ms | 5.77 µs |
| SM2 sign DER | 11.550 ms | 11.520 ms | 11.580 ms | 11.550 ms | 11.550 ms | 30.00 µs |
| SM2 verify DER | 17.900 ms | 17.810 ms | 17.920 ms | 17.877 ms | 17.900 ms | 58.59 µs |
| SM2 ASN.1 encrypt 48B | 28.510 ms | 23.000 ms | 22.640 ms | 24.717 ms | 23.000 ms | 3.290 ms |
| SM2 ASN.1 decrypt 48B | 11.400 ms | 11.270 ms | 11.340 ms | 11.337 ms | 11.340 ms | 65.06 µs |
| SM2 key exchange (GB/T 32918.3) | 23.390 ms | 23.490 ms | 23.530 ms | 23.470 ms | 23.490 ms | 72.11 µs |
| X.509 SM2 cert parse + verify | 18.790 ms | 18.760 ms | 18.650 ms | 18.733 ms | 18.760 ms | 73.71 µs |
| RecordLayer SM4-CBC-HMAC-SM3 seal+open 1KB | 147.43 µs | 147.71 µs | 148.44 µs | 147.86 µs | 147.71 µs | 521.44 ns |
| RecordLayer SM4-GCM seal+open 1KB | 141.73 µs | 141.48 µs | 142.00 µs | 141.74 µs | 141.73 µs | 260.06 ns |
| SM9 BN256 R-ate pairing e(P2, P1) | 102.360 ms | 100.080 ms | 103.580 ms | 102.007 ms | 102.360 ms | 1.777 ms |
| SM9 G1 scalar mul | 21.640 ms | 22.590 ms | 21.640 ms | 21.957 ms | 21.640 ms | 548.48 µs |
| SM9 G2 scalar mul | 59.490 ms | 58.800 ms | 58.730 ms | 59.007 ms | 58.800 ms | 420.04 µs |
| SM9 sign (GB/T 38635.2) | 320.640 ms | 326.470 ms | 317.270 ms | 321.460 ms | 320.640 ms | 4.654 ms |
| SM9 verify (GB/T 38635.2) | 468.290 ms | 466.210 ms | 458.820 ms | 464.440 ms | 466.210 ms | 4.977 ms |
| SM9 key exchange roundtrip (GB/T 38635.3) | 1.080 s | 1.080 s | 956.240 ms | 1.039 s | 1.080 s | 71.453 ms |
| SM9 KEM encap+decap (GB/T 38635.4) | 445.600 ms | 442.510 ms | 444.650 ms | 444.253 ms | 444.650 ms | 1.583 ms |
| SM9 PKE KDF-XOR encrypt+decrypt | 444.650 ms | 445.060 ms | 462.850 ms | 450.853 ms | 445.060 ms | 10.391 ms |
| SM9 PKE SM4-ECB-PKCS7 encrypt+decrypt | 442.330 ms | 442.670 ms | 446.160 ms | 443.720 ms | 442.670 ms | 2.120 ms |
#### OpenSSL 3.5.6
| algorithm | run1 MB/s | run2 MB/s | run3 MB/s | mean | median | stdev |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| SM4-ECB | 127.14 | 126.36 | 130.76 | 128.09 | 127.14 | 2.34 |
| SM4-CBC encrypt | 115.43 | 115.40 | 117.44 | 116.09 | 115.43 | 1.17 |
| SM4-CBC decrypt | 125.27 | 127.25 | 127.39 | 126.64 | 127.25 | 1.18 |
| SM4-CTR | 113.02 | 112.80 | 111.56 | 112.46 | 112.80 | 0.79 |
| SM4-GCM | 123.72 | 126.98 | 124.80 | 125.16 | 124.80 | 1.66 |
| SM3 | 326.66 | 341.43 | 325.87 | 331.32 | 326.66 | 8.77 |
