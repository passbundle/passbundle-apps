// Every field that hides what's typed in it is kept out of the keyboard's
// learning too, read from the app's code, so a new one can't miss it.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('a keyboard never learns from a field that hides what\'s typed', () {
    final missing = <String>[];
    var hidden = 0;
    for (final file in Directory('lib').listSync().whereType<File>()) {
      if (!file.path.endsWith('.dart')) continue;
      final code = file.readAsStringSync();
      for (final start in RegExp(r'\bText(Form)?Field\(').allMatches(code)) {
        // To the parenthesis that closes it.
        var open = 0;
        var end = start.end - 1;
        do {
          if (code[end] == '(') open++;
          if (code[end] == ')') open--;
          end++;
        } while (open > 0);
        final field = code.substring(start.start, end);
        if (!field.contains('obscureText:')) continue;
        hidden++;
        if (!field.contains('enableIMEPersonalizedLearning:')) {
          final line = '\n'.allMatches(code.substring(0, start.start)).length;
          missing.add('${file.path}:${line + 1}');
        }
      }
    }
    expect(hidden, greaterThan(15));
    expect(missing, isEmpty);
  });
}
