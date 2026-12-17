#!/bin/sh

# Generate data sets for test_functional_downloads

FILENAME="My_Test_Download.bin" # a non-obfuscated filename: capitals and spaces

fallocate -l100k $FILENAME
rar a basic_rar5/testfile  $FILENAME

rm test_zip/*
zip test_zip/testfile.zip $FILENAME

rm test_7zip/*
7z a test_7zip/testfile.7z $FILENAME
rar a -psecret test_passworded\{\{secret\}\}/passworded-file $FILENAME
rm $FILENAME

FILENAME100k="My_Test_Download.bin"
cd obfuscated_single_rar_set
rm *
fallocate -l100k $FILENAME100k
rar a postfile  -v15k -m0  $FILENAME100k
for FILE in *rar ; do mv $FILE `uuidgen` ; done
rm $FILENAME100k
cd ..


UNICODE_FILENAME="我喜欢编程_My_Test_Download.bin"
cd unicode_rar
rm *
fallocate -l100k $UNICODE_FILENAME
rar a 我喜欢编程  -v20k -m0 $UNICODE_FILENAME
par2 create -r10 -n7 我喜欢编程  *rar
rm $UNICODE_FILENAME
cd ..




# 3750k in 8 articles, the test makes the first one unavailable
cd obfuscated_missing_first_article
rm *
python3 -c "import sys; sys.stdout.buffer.write(b''.join((b'My_Test_Download.bin block %d\0\n' % i * 20000)[:500000] for i in range(8))[:3750000])" > $FILENAME
par2 create -s500000 -c1 -n1 $FILENAME.par2 $FILENAME
mv $FILENAME `uuidgen`
for FILE in *par2 ; do mv $FILE `echo $FILE | sed "s/$FILENAME/c3f1a9e4/"` ; done
cd ..

# A stored RAR set made by rars, with 4 recovery blocks and 30 more in another file, and a par2 set that also holds a plain file
cd mapped_extraction
rm *
python3 -c "
import random, rars
builder = rars.RarBuilder(version='rar50', level=0, volume_size=16384)
for name, seed, size in (('one.bin', 1, 30000), ('dir/two.bin', 2, 200), ('three.bin', 3, 45000)):
    builder.add_bytes(random.Random(seed).randbytes(size), name, mtime=1700000000)
builder.write('set.part01.rar')
open('readme.nfo', 'wb').write(random.Random(4).randbytes(5000))
"
par2 create -s1024 -c4 -n1 set.par2 set.part0*.rar
mv set.vol0+4.par2 set.vol00+04.par2
mkdir more && cp set.part0*.rar more && cd more
par2 create -s1024 -c30 -f4 -n1 set.par2 set.part0*.rar
mv set.vol04+30.par2 .. && cd .. && rm -r more
par2 create -s1024 -c30 -n1 mixed.par2 set.part0*.rar readme.nfo
cd ..
