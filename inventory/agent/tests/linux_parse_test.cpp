// Tests for the Linux text parsers (platform/linux/linux_parse.cpp) against realistic samples. Runs on any OS.
#include <cstdio>
#include <string>

#include "../platform/linux/linux_parse.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, #cond); } } while (0)
#define CHECK_EQ(a, b) do { auto _a = (a); auto _b = (b); if (!(_a == _b)) { ++failures; printf("FAIL line %d: %s == %s\n   got: %s\n", __LINE__, #a, #b, std::string(_a).c_str()); } } while (0)

static void test_os_release() {
    auto m = linuxparse::OsRelease("# c\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nSINGLE='x y'\n\nbad line\n");
    CHECK_EQ(m["PRETTY_NAME"], std::string("Ubuntu 24.04.1 LTS"));
    CHECK_EQ(m["ID"], std::string("ubuntu"));
    CHECK_EQ(m["SINGLE"], std::string("x y"));
    CHECK(m.count("bad line") == 0);
}

static void test_machine_id() {
    CHECK_EQ(linuxparse::MachineIdToUuid("0123456789abcdef0123456789ABCDEF\n"), std::string("01234567-89ab-cdef-0123-456789abcdef"));
    CHECK_EQ(linuxparse::MachineIdToUuid("short"), std::string(""));
    CHECK_EQ(linuxparse::MachineIdToUuid("zz23456789abcdef0123456789abcdef"), std::string(""));
}

static void test_dpkg() {
    const char* st =
        "Package: openssl\nStatus: install ok installed\nPriority: optional\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n"
        "Version: 3.0.13-0ubuntu3.4\nDescription: Secure Sockets Layer toolkit\n  The Secure Sockets Layer toolkit.\n  Status: not a field\n\n"
        "Package: oldpkg\nStatus: deinstall ok config-files\nVersion: 1.0\n\n"
        "Package: halfway\nStatus: install ok half-configured\nVersion: 2.0\n\n"
        "Package: held\nStatus: hold ok installed\nMaintainer: Someone\nVersion: 9\n";   // no trailing blank line
    auto s = linuxparse::Dpkg(st);
    CHECK(s.size() == 2);
    CHECK_EQ(s[0].name, std::string("openssl"));
    CHECK_EQ(s[0].version, std::string("3.0.13-0ubuntu3.4"));
    CHECK_EQ(s[0].publisher, std::string("Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>"));
    CHECK_EQ(s[1].name, std::string("held"));
}

static void test_apk_rpm_pacman() {
    auto a = linuxparse::Apk("C:Q1abc=\nP:musl\nV:1.2.4-r2\nA:x86_64\nm:Timo Teras <x@y>\n\nP:busybox\nV:1.36.1-r5\n\n");
    CHECK(a.size() == 2 && a[0].name == "musl" && a[0].version == "1.2.4-r2" && a[0].publisher == "Timo Teras <x@y>" && a[1].publisher.empty());
    auto r = linuxparse::Rpm("bash\t5.1.8-6.el9\tRed Hat, Inc.\ngpg-pubkey\t1\t(none)\nzlib\t1.2.11-40.el9\t(none)\n\n");
    CHECK(r.size() == 2 && r[0].publisher == "Red Hat, Inc." && r[1].publisher.empty());
    Soft p;
    CHECK(linuxparse::PacmanDesc("%NAME%\nbash\n\n%VERSION%\n5.2.026-2\n\n%PACKAGER%\nArch Dev <a@b>\n", p));
    CHECK(p.name == "bash" && p.version == "5.2.026-2" && p.publisher == "Arch Dev <a@b>");
    CHECK(!linuxparse::PacmanDesc("garbage", p));
}

static void test_ipv6_format() {
    unsigned char loop[16] = {0}; loop[15] = 1;
    CHECK_EQ(linuxparse::FormatIPv6(loop), std::string("::1"));
    unsigned char any[16] = {0};
    CHECK_EQ(linuxparse::FormatIPv6(any), std::string("::"));
    unsigned char ll[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x0c, 0x29, 0xff, 0xfe, 0x2c, 0x8d, 0xb4};
    CHECK_EQ(linuxparse::FormatIPv6(ll), std::string("fe80::20c:29ff:fe2c:8db4"));
    unsigned char mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 5};
    CHECK_EQ(linuxparse::FormatIPv6(mapped), std::string("::ffff:192.168.1.5"));
    unsigned char one[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1};   // two zero runs: the longest is compressed
    CHECK_EQ(linuxparse::FormatIPv6(one), std::string("2001:db8:0:1:1::1"));
    unsigned char single[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5};
    CHECK_EQ(linuxparse::FormatIPv6(single), std::string("2001:db8:0:1:2:3:4:5"));          // one zero group is not compressed
}

static void test_proc_net() {
    const char* tcp =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 20153 1 0000000000000000 100 0 0 10 0\n"
        "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18902 1 0000000000000000 100 0 0 10 0\n"
        "   2: 0F75A8C0:0016 0275A8C0:C4D2 01 00000000:00000000 02:000A1B2C 00000000     0        0 31337 2 0000000000000000 20 4 30 10 -1\n";
    auto t = linuxparse::ProcNet(tcp, false);
    CHECK(t.size() == 2);                                    // the ESTABLISHED row (state 01) is not a listener
    CHECK_EQ(t[0].address, std::string("127.0.0.1"));
    CHECK(t[0].port == 53 && t[0].inode == 20153);
    CHECK_EQ(t[1].address, std::string("0.0.0.0"));
    CHECK(t[1].port == 22 && t[1].inode == 18902);

    const char* tcp6 =
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18915 1 0000000000000000 100 0 0 10 0\n"
        "   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 24680 1 0000000000000000 100 0 0 10 0\n"
        "   2: 0000000000000000FFFF00000501A8C0:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 24681 1 0000000000000000 100 0 0 10 0\n";
    auto t6 = linuxparse::ProcNet(tcp6, false);
    CHECK(t6.size() == 3);
    CHECK_EQ(t6[0].address, std::string("::"));
    CHECK_EQ(t6[1].address, std::string("::1"));             // 0x01000000 little-endian word = ...:0001
    CHECK(t6[1].port == 631);
    CHECK_EQ(t6[2].address, std::string("::ffff:192.168.1.5"));

    const char* udp =
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
        "  101: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 20152 2 0000000000000000 0\n"
        "  205: 0F75A8C0:0044 0175A8C0:0043 01 00000000:00000000 00:00000000 00000000     0        0 99999 2 0000000000000000 0\n";
    auto u = linuxparse::ProcNet(udp, true);
    CHECK(u.size() == 1 && u[0].port == 53 && u[0].inode == 20152);
    CHECK_EQ(u[0].address, std::string("127.0.0.53"));

    CHECK(linuxparse::ProcNet("", false).empty());
    CHECK(linuxparse::ProcNet("header\nshort row\n", false).empty());
}

static void test_socket_inode() {
    CHECK(linuxparse::SocketInode("socket:[18902]") == 18902);
    CHECK(linuxparse::SocketInode("pipe:[123]") == -1);
    CHECK(linuxparse::SocketInode("socket:[]") == -1);
    CHECK(linuxparse::SocketInode("socket:[12x]") == -1);
    CHECK(linuxparse::SocketInode("/dev/null") == -1);
}

static void test_systemd() {
    const char* files = "ssh.service enabled enabled\ncron.service enabled enabled\ngetty@.service enabled enabled\nsystemd-fsck@.service static -\n";
    const char* units =
        "ssh.service loaded active running OpenBSD Secure Shell server\n"
        "cron.service loaded active running Regular background program processing daemon\n"
        "apt-daily.service loaded inactive dead Daily apt download activities\n"
        "snap.lxd.activate.service not-found inactive dead snap.lxd.activate.service\n"
        "ssh.socket loaded active running OpenBSD Secure Shell socket\n"
        "short.service loaded active\n";
    auto s = linuxparse::Systemd(units, files);
    CHECK(s.size() == 4);
    CHECK_EQ(s[0].name, std::string("ssh"));
    CHECK_EQ(s[0].display, std::string("OpenBSD Secure Shell server"));
    CHECK_EQ(s[0].status, std::string("running"));
    CHECK_EQ(s[0].start, std::string("enabled"));
    CHECK_EQ(s[2].name, std::string("apt-daily"));
    CHECK_EQ(s[2].status, std::string("dead"));
    CHECK_EQ(s[2].start, std::string(""));                   // not in list-unit-files
    CHECK(linuxparse::Systemd("", "").empty());
}

int main() {
    test_os_release(); test_machine_id(); test_dpkg(); test_apk_rpm_pacman(); test_ipv6_format(); test_proc_net();
    test_socket_inode(); test_systemd();
    printf(failures ? "%d check(s) FAILED\n" : "all linux parser tests passed\n", failures);
    return failures ? 1 : 0;
}
