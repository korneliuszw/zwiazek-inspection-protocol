import 'dart:convert';
import 'dart:typed_data';

import 'package:cbor/cbor.dart';
import 'package:crypto/crypto.dart';
import 'package:pointycastle/export.dart';

const inspectionPrefix = 'PARSETA1:';

String compact64(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');
Uint8List read64(String value) => base64Url.decode(base64Url.normalize(value));

CborValue _value(Object? input) {
  if (input is Uint8List) return CborBytes(input);
  if (input is List) return CborList(input.map(_value).toList());
  if (input is Map) {
    final entries =
        input.entries
            .map((e) => MapEntry(_value(e.key), _value(e.value)))
            .toList();
    entries.sort((a, b) {
      final first = cbor.encode(a.key);
      final second = cbor.encode(b.key);
      // cbor's encodeCanonical uses length-first key ordering.
      final length = first.length.compareTo(second.length);
      if (length != 0) return length;
      for (var i = 0; i < first.length; i++) {
        final difference = first[i].compareTo(second[i]);
        if (difference != 0) return difference;
      }
      return 0;
    });
    return CborMap(Map.fromEntries(entries));
  }
  return CborValue(input);
}

Uint8List inspectionBytes(Object? value) =>
    Uint8List.fromList(cbor.encode(_value(value)));
Uint8List _kid(Uint8List key) =>
    Uint8List.fromList(sha256.convert(key).bytes.take(16).toList());
Uint8List _bytes(CborValue value) =>
    Uint8List.fromList((value as CborBytes).bytes);

class SignedInspection {
  SignedInspection._(this.header, this.payload, this.signature);
  final Uint8List header;
  final Uint8List payload;
  final Uint8List signature;

  static SignedInspection parse(Uint8List encoded) {
    if (encoded.length > 64 * 1024)
      throw const FormatException('Inspection too large');
    final object = cbor.decode(encoded);
    if (object is! CborList ||
        object.tags.length != 1 ||
        object.tags.single != 18 ||
        object.length != 4 ||
        object[1] is! CborMap ||
        (object[1] as CborMap).isNotEmpty) {
      throw const FormatException('Invalid COSE object');
    }
    final result = SignedInspection._(
      _bytes(object[0]),
      _bytes(object[2]),
      _bytes(object[3]),
    );
    if (result.signature.length != 64)
      throw const FormatException('Invalid signature length');
    return result;
  }

  static Uint8List _structure(Uint8List header, Uint8List payload) =>
      inspectionBytes(['Signature1', header, Uint8List(0), payload]);

  static Future<Uint8List> create(
    Map<String, Object?> fields,
    Uint8List key,
    Future<Uint8List> Function(Uint8List) sign,
  ) async {
    final header = inspectionBytes({1: -9, 4: _kid(key)});
    final payload = inspectionBytes(fields);
    final signature = await sign(_structure(header, payload));
    if (signature.length != 64)
      throw const FormatException('Invalid signature length');
    return Uint8List.fromList(
      cbor.encode(
        CborList(
          [
            CborBytes(header),
            CborMap({}),
            CborBytes(payload),
            CborBytes(signature),
          ],
          tags: [18],
        ),
      ),
    );
  }

  Map<String, dynamic> verify(Uint8List key, String expectedType) {
    final fields = cbor.decode(header) as CborMap;
    if (fields.length != 2 ||
        fields[CborSmallInt(1)]?.toObject() != -9 ||
        compact64(_bytes(fields[CborSmallInt(4)]!)) != compact64(_kid(key)) ||
        key.length != 65 ||
        key.first != 4)
      throw const FormatException('Unknown signing key');
    BigInt scalar(Iterable<int> values) =>
        values.fold(BigInt.zero, (acc, byte) => (acc << 8) | BigInt.from(byte));
    final curve = ECDomainParameters('prime256v1');
    final point = curve.curve.decodePoint(key);
    if (point == null || point.isInfinity) {
      throw const FormatException('Invalid P-256 point');
    }
    final x = point.x!;
    final y = point.y!;
    final expected = x.square() * x + curve.curve.a! * x + curve.curve.b!;
    if (y.square().toBigInteger() != expected.toBigInteger()) {
      throw const FormatException('Invalid P-256 point');
    }
    final signer = ECDSASigner(SHA256Digest())
      ..init(false, PublicKeyParameter(ECPublicKey(point, curve)));
    if (!signer.verifySignature(
      _structure(header, payload),
      ECSignature(scalar(signature.take(32)), scalar(signature.skip(32))),
    )) {
      throw const FormatException('Invalid inspection signature');
    }
    final data = Map<String, dynamic>.from(
      cbor.decode(payload).toObject() as Map,
    );
    if (data['type'] != expectedType || data['v'] != 1)
      throw const FormatException('Unsupported inspection format');
    return data;
  }
}

Uint8List inspectionByteField(Object? value) =>
    Uint8List.fromList(List<int>.from(value as List));

class VerifiedInspection {
  const VerifiedInspection(
    this.credential,
    this.snapshot,
    this.currentStatus,
    this.received,
  );
  final Map<String, dynamic> credential;
  final Map<String, dynamic> snapshot;
  final bool currentStatus;
  final Set<String> received;
}

VerifiedInspection verifyInspection(
  String code,
  Uint8List root,
  DateTime now, {
  String? cachedManifest,
}) {
  if (!code.startsWith(inspectionPrefix) || code.length > 87_400)
    throw const FormatException('Invalid QR');
  final proof = SignedInspection.parse(
    read64(code.substring(inspectionPrefix.length)),
  );
  final envelope = Map<String, dynamic>.from(
    cbor.decode(proof.payload).toObject() as Map,
  );
  final manifest = SignedInspection.parse(
    inspectionByteField(envelope['manifest']),
  ).verify(root, 'parseta-manifest');
  final permit = SignedInspection.parse(
    inspectionByteField(envelope['credential']),
  ).verify(inspectionByteField(manifest['key']), 'parseta-permit');
  final snapshot = proof.verify(
    inspectionByteField(permit['key']),
    'parseta-snapshot',
  );
  final seconds = now.millisecondsSinceEpoch ~/ 1000;
  final issued = snapshot['issuedAt'] as int;
  final expiry = snapshot['exp'] as int;
  final cached =
      cachedManifest == null
          ? null
          : SignedInspection.parse(
            read64(cachedManifest),
          ).verify(root, 'parseta-manifest');
  final trust =
      cached != null &&
              (cached['sequence'] as int) >= (manifest['sequence'] as int)
          ? cached
          : manifest;
  if (expiry - issued != 120 ||
      issued > seconds + 30 ||
      expiry < seconds - 30 ||
      inspectionByteField(snapshot['presentation']).length != 16 ||
      (trust['issuedAt'] as int) > seconds + 30 ||
      (trust['revoked'] as List).contains(permit['serial']) ||
      compact64(inspectionByteField(trust['key'])) !=
          compact64(inspectionByteField(manifest['key']))) {
    throw const FormatException('Expired or revoked inspection');
  }
  if (permit['issuedAt'] is! int ||
      permit['exp'] is! int ||
      (permit['issuedAt'] as int) > issued + 30 ||
      (permit['exp'] as int) <= (permit['issuedAt'] as int) ||
      (permit['exp'] as int) < seconds - 30 ||
      (permit['exp'] as int) - (permit['issuedAt'] as int) > 86400) {
    throw const FormatException('Invalid credential dates');
  }
  final received = <String>{};
  final catches = snapshot['catches'] as List;
  final ids = <String>{};
  if (catches.length > 250 ||
      catches.any((fish) {
        return fish is! List ||
            fish.length != 9 ||
            fish[0] is! String ||
            !ids.add(fish[0] as String) ||
            fish[1] is! String ||
            fish[2] is! String ||
            fish[3] is! int ||
            (fish[3] as int).abs() > 8640000000000000 ||
            fish[4] is! int ||
            (fish[5] != null && fish[5] is! int) ||
            (fish[6] != null && fish[6] is! int) ||
            (fish[7] != 'retained' && fish[7] != 'released') ||
            fish[8] is! int;
      })) {
    throw const FormatException('Invalid catch list');
  }
  if (snapshot['receipt'] case final encoded?) {
    try {
      final receipt = SignedInspection.parse(
        inspectionByteField(encoded),
      ).verify(inspectionByteField(manifest['key']), 'parseta-receipt');
      if (receipt['owner'] == permit['owner'] &&
          receipt['sessionId'] == snapshot['sessionId']) {
        final rows =
            (receipt['catches'] as List)
                .map((row) => compact64(inspectionBytes(row)))
                .toSet();
        for (final fish in catches) {
          final tuple = [fish[0], fish[8], fish[2], ...fish.sublist(3, 8)];
          if (rows.contains(compact64(inspectionBytes(tuple))))
            received.add(fish[0] as String);
        }
      }
    } catch (_) {
      // A receipt signed by a retired key does not verify under the current issuer.
    }
  }
  return VerifiedInspection(
    permit,
    snapshot,
    (trust['exp'] as int) >= seconds && (permit['exp'] as int) >= seconds,
    received,
  );
}

List<String> inspectionFrames(String code) {
  const size = 850;
  if (code.length <= 1400) return [code];
  final count = (code.length / size).ceil();
  if (count > 104) throw const FormatException('Inspection too large');
  final id = sha256.convert(utf8.encode(code)).toString().substring(0, 16);
  return List.generate(count, (index) {
    final end = (index + 1) * size;
    return 'PARSETA1F:$id:$index:$count:${code.substring(index * size, end < code.length ? end : code.length)}';
  });
}

class InspectionFrameReader {
  final _parts = <int, String>{};
  String? _id;
  int? _count;

  String? add(String frame) {
    if (frame.startsWith(inspectionPrefix)) return frame;
    if (frame.length > 920) throw const FormatException('Invalid QR frame');
    final match = RegExp(
      r'^PARSETA1F:([0-9a-f]{16}):(\d{1,3}):(\d{1,3}):(.+)$',
    ).firstMatch(frame);
    if (match == null) throw const FormatException('Invalid QR frame');
    final id = match[1]!;
    final index = int.parse(match[2]!);
    final count = int.parse(match[3]!);
    if (count < 2 || count > 104 || index >= count)
      throw const FormatException('Invalid QR frame');
    if (_id != id || _count != count) {
      _parts.clear();
      _id = id;
      _count = count;
    }
    _parts[index] = match[4]!;
    if (_parts.length != count) return null;
    final code = List.generate(count, (index) => _parts[index]!).join();
    _parts.clear();
    if (!sha256.convert(utf8.encode(code)).toString().startsWith(id))
      throw const FormatException('Incomplete QR');
    return code;
  }
}
