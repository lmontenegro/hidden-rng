PAPER := whitepaper

.PHONY: all clean watch open

all: $(PAPER).pdf

$(PAPER).pdf: $(PAPER).tex sections/*.tex
	tectonic --keep-logs --synctex $(PAPER).tex

open: $(PAPER).pdf
	open $(PAPER).pdf

watch:
	tectonic --keep-logs --synctex --keep-intermediates -X watch $(PAPER).tex

clean:
	rm -f $(PAPER).pdf $(PAPER).aux $(PAPER).log $(PAPER).out \
	      $(PAPER).toc $(PAPER).synctex.gz
