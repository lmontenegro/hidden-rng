PAPER := usenix_paper

.PHONY: all clean open

all: $(PAPER).pdf

$(PAPER).pdf: $(PAPER).tex sections/*.tex references.bib
	tectonic --keep-logs --synctex $(PAPER).tex

open: $(PAPER).pdf
	open $(PAPER).pdf

clean:
	rm -f $(PAPER).pdf $(PAPER).aux $(PAPER).bbl $(PAPER).blg \
	      $(PAPER).log $(PAPER).out $(PAPER).toc $(PAPER).synctex.gz
