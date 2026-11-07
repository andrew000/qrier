#!/usr/bin/env perl
# Покриття без функцій модулів `tests`. Модулі `#[cfg(test)]` лежать у тих самих файлах, що й код, а
# підсумок `llvm-cov report` за файлами не застосовує фільтрів за іменем функції: перевірено, `-name-regex`
# не змінює TOTAL, а `-show-functions` дає рядки окремих функцій без підсумку файлу. Тому число
# рахується тут за експортом, а без фільтра мусить збігтися зі звітом самого llvm-cov (аргумент --check).
#
# Використання: coverage-no-tests.pl <export.json> <export.lcov> [--check <таблиця звіту>]
#
# Правила ті самі, що в llvm-cov:
# - функція: група екземплярів за файлом і початком; покрита, якщо виконувався хоч один екземпляр;
# - області: лише вид 0 (CodeRegion), у групі найбільше значення серед екземплярів;
# - рядки: записи DA із lcov, де llvm-cov уже об'єднав екземпляри. Звіт llvm-cov лічить рядок, спільний
#   для кількох функцій (замикання в рядку функції), кілька разів, тому тут рядків не більше, ніж у звіті.
#   Перевірка вимагає точного збігу функцій і областей, а для рядків лише цієї різниці, не більшої за 2 %.
# Функцією тесту є та, чий шлях у зміненому імені містить компонент `5tests`. Рядками тесту є рядки її
# областей, якщо вони не належать жодній іншій функції.
use strict;
use warnings;
use utf8;
use JSON::PP;
use List::Util qw(max);

my ($json_path, $lcov_path, $flag, $report_path) = @ARGV;
die "використання: coverage-no-tests.pl <json> <lcov> [--check <таблиця>]\n" unless defined $lcov_path;
binmode STDOUT, ':utf8';
binmode STDERR, ':utf8';

sub slurp {
    my ($path) = @_;
    open my $file, '<:raw', $path or die "$path: $!\n";
    local $/;
    return <$file>;
}

sub is_test {
    my ($name) = @_;
    return $name =~ /(?<![0-9])5tests/;
}

my $export = decode_json(slurp($json_path));
# Список функцій експорту містить і чужі крейти, а файли вже відібрано фільтром за іменем файлу.
my %own_files = map { $_->{filename} => 1 } @{ $export->{data}[0]{files} };
my @functions = grep { $own_files{ $_->{filenames}[0] } } @{ $export->{data}[0]{functions} };

# Рядки, де є код нетестових функцій, і рядки функцій тестів.
my (%code_lines, %test_lines);
for my $function (@functions) {
    my $target = is_test($function->{name}) ? \%test_lines : \%code_lines;
    for my $region (@{ $function->{regions} }) {
        my ($line_start, undef, $line_end, undef, undef, $file_id, undef, $kind) = @$region;
        next if $kind != 0;
        my $file = $function->{filenames}[$file_id];
        $target->{$file}{$_} = 1 for $line_start .. $line_end;
    }
}

# Групи екземплярів. Файл функції є першим у її списку.
sub summary {
    my ($filter) = @_;
    my %groups;
    for my $function (@functions) {
        next if $filter && is_test($function->{name});
        my @regions = grep { $_->[7] == 0 } @{ $function->{regions} };
        next unless @regions;
        my $file = $function->{filenames}[0];
        my $key = join ':', $file, $regions[0][0], $regions[0][1];
        my $group = $groups{$key} //= { file => $file, count => 0, regions => 0, covered => 0 };
        $group->{count} += $function->{count};
        $group->{regions} = max($group->{regions}, scalar @regions);
        $group->{covered} = max($group->{covered}, scalar grep { $_->[4] > 0 } @regions);
    }
    my %files;
    for my $group (values %groups) {
        my $file = $files{ $group->{file} } //= { functions => 0, functions_hit => 0, regions => 0, regions_hit => 0, lines => 0, lines_hit => 0 };
        $file->{functions}++;
        $file->{functions_hit}++ if $group->{count} > 0;
        $file->{regions} += $group->{regions};
        $file->{regions_hit} += $group->{covered};
    }

    my $current;
    for my $line (split /\n/, slurp($lcov_path)) {
        if ($line =~ /^SF:(.*)$/) {
            $current = $1;
        } elsif ($line =~ /^DA:(\d+),(\d+)/) {
            my ($number, $hits) = ($1, $2);
            next if $filter && $test_lines{$current}{$number} && !$code_lines{$current}{$number};
            my $file = $files{$current} //= { functions => 0, functions_hit => 0, regions => 0, regions_hit => 0, lines => 0, lines_hit => 0 };
            $file->{lines}++;
            $file->{lines_hit}++ if $hits > 0;
        }
    }
    return \%files;
}

sub percent {
    my ($hit, $all) = @_;
    return $all == 0 ? '-' : sprintf('%.2f%%', 100 * $hit / $all);
}

sub row {
    my ($name, $s) = @_;
    return join '|', $name,
        $s->{lines}, $s->{lines} - $s->{lines_hit}, percent($s->{lines_hit}, $s->{lines}),
        $s->{functions}, $s->{functions} - $s->{functions_hit}, percent($s->{functions_hit}, $s->{functions}),
        $s->{regions}, $s->{regions} - $s->{regions_hit}, percent($s->{regions_hit}, $s->{regions});
}

sub table {
    my ($files) = @_;
    my %total;
    my @rows;
    for my $path (sort keys %$files) {
        my $file = $files->{$path};
        $total{$_} += $file->{$_} for keys %$file;
        my ($name) = $path =~ m{([^/]+)$};
        push @rows, row($name, $file);
    }
    push @rows, row('TOTAL', \%total);
    return @rows;
}

if (defined $flag && $flag eq '--check') {
    my ($expected) = grep { /^TOTAL\|/ } split /\n/, slurp($report_path);
    my ($actual) = grep { /^TOTAL\|/ } table(summary(0));
    my @expected = split /\|/, $expected;
    my @actual = split /\|/, $actual;
    my $same = join('|', @expected[4 .. 9]) eq join('|', @actual[4 .. 9]);
    my $lines_close = $actual[1] <= $expected[1] && $expected[1] - $actual[1] <= 0.02 * $expected[1];
    die "розбіжність зі звітом llvm-cov:\n  звіт  $expected\n  тут   $actual\n" unless $same && $lines_close;
}

print "$_\n" for table(summary(1));
