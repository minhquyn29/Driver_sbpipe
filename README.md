# sbpipe — Character Pipe Device Driver

Bài tập lớn cuối học phần **Lập trình điều khiển thiết bị** (HK I, 2026–2027).
Driver `sbpipe.ko` được phát triển từ `driver/simplebuf.c` thành character device hoạt động như pipe cho phép nhiều tiến trình đọc/ghi đồng thời an toàn.

## Cấu trúc thư mục

- `driver/simplebuf.c`: mã nguồn driver gốc dùng làm nền tảng.
- `driver/sbpipe.c`: mã nguồn driver `sbpipe` (ring buffer, `mutex`, wait queue, `O_NONBLOCK`, `poll()`, `stream_open()`).
- `driver/Makefile`: Makefile biên dịch module `sbpipe.ko` bằng kbuild.
- `tests/test_sbpipe.c`: chương trình kiểm thử viết bằng C (`pthreads`, stress test tự kiểm chứng bằng FNV-1a).
- `scripts/run_tests.sh`: script duy nhất chạy toàn bộ 16 test case (`TC01a`–`TC15`), theo dõi `dmesg`, trả mã thoát `0` khi đạt tất cả.
- `logs/`: log gốc của lần chạy kiểm thử chính thức (`*_20261222_151223.log`) và `logs/buggy/` lưu log lần chạy trên bản cố ý bỏ lock (`*_20261222_152011.log`).
- `report/`: báo cáo PDF cuối cùng.

## Môi trường thực thi & kiểm thử

- Nền tảng: QEMU `x86_64` (2 vCPU, `nproc=2`), kernel `5.15.163-edu`.
- Máy biên dịch (WSL): `gcc 12.5.0`, cây mã nguồn kernel tại `/home/quyenlm/linux-5.15.163`.
- Lưu ý: máy ảo QEMU không cài sẵn `gcc`, nên cả module `.ko` và binary test (`-static`) đều được biên dịch trên WSL rồi chuyển qua `scp`.

## Hướng dẫn biên dịch (trên WSL)

```bash
# 1. Biên dịch kernel module (truyền KDIR nếu đường dẫn kernel khác)
cd driver
make clean && make KDIR=/home/quyenlm/linux-5.15.163

# 2. Biên dịch bộ test C (static để chạy trực tiếp trong QEMU)
cd ..
gcc -O2 -Wall -Wextra -Werror -pthread -static tests/test_sbpipe.c -o tests/test_sbpipe
```

## Hướng dẫn chuyển sang QEMU & chạy toàn bộ kiểm thử

```bash
# Trên WSL: chuyển file sang QEMU
scp -P 2223 driver/sbpipe.ko tests/test_sbpipe scripts/run_tests.sh \
    student@172.22.96.1:~/sbpipe-project/

# Trên QEMU: chạy bộ test đầy đủ (stress test 4W/4R trong 60 giây)
cd ~/sbpipe-project
chmod +x run_tests.sh test_sbpipe
sudo ./run_tests.sh ./sbpipe.ko ./test_sbpipe 60
echo "EXIT_CODE=$?"
```

## Tham số module

- `capacity` (uint, quyền `0444`, mặc định `4096`): dung lượng ring buffer (byte) cho mỗi thiết bị `/dev/sbpipe0` và `/dev/sbpipe1`. Giá trị hợp lệ: `64..16777216` (từ chối nhỏ hơn `64` bằng `-EINVAL` để đảm bảo tính nguyên tử của `write() <= 64`).

```bash
sudo insmod sbpipe.ko capacity=128
cat /sys/module/sbpipe/parameters/capacity
sudo rmmod sbpipe
```
END_README
