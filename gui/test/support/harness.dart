// Outils communs aux tests de panneaux : fenêtre de bureau, E/S réelles,
// faux sélecteur de fichiers.
import 'dart:io';
import 'dart:typed_data';

import 'package:cross_file/cross_file.dart';
import 'package:file_picker_platform_interface/file_picker_platform_interface.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

/// Monte [panel] dans une fenêtre de taille « bureau ».
Future<void> pumpPanel(
  WidgetTester tester,
  Widget panel, {
  Size size = const Size(1600, 1100),
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(MaterialApp(home: Scaffold(body: panel)));
  await tester.pump();
}

/// Laisse aboutir les E/S réelles (fichiers, processus), invisibles pour
/// l'horloge simulée des tests, puis redessine.
Future<void> settleIo(WidgetTester tester, {int rounds = 5}) async {
  for (var i = 0; i < rounds; i++) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 40)),
    );
    await tester.pump(const Duration(milliseconds: 100));
  }
}

final class _LocalFile extends PlatformFile {
  final String _path;
  _LocalFile(this._path);

  @override
  String get name => _path.split('/').last;
  @override
  Uri get uri => Uri.file(_path);
  @override
  XFile get xFile => XFile(_path);
  @override
  int? lengthSync() => File(_path).lengthSync();
  @override
  Future<int?> length() async => File(_path).lengthSync();
  @override
  Future<Uint8List> readAsBytes() => File(_path).readAsBytes();
  @override
  Stream<Uint8List> readAsByteStream() =>
      File(_path).openRead().map(Uint8List.fromList);
}

/// Sélecteur qui « choisit » les chemins de [queue], dans l'ordre.
class FakeFilePicker extends FilePickerPlatform {
  final List<String?> queue;
  FakeFilePicker(this.queue);

  static void install(List<String?> queue) =>
      FilePickerPlatform.instance = FakeFilePicker(queue);

  String? _next() => queue.isEmpty ? null : queue.removeAt(0);

  @override
  Future<PlatformFile?> pickFile({
    String? dialogTitle,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Function(FilePickerStatus)? onFileLoading,
    int compressionQuality = 0,
    AndroidOptions androidOptions = const AndroidOptions(),
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    final path = _next();
    return path == null ? null : _LocalFile(path);
  }
}
